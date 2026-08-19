use clap::Parser;
use colored::*;
use indicatif::{ProgressBar, ProgressStyle};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, USER_AGENT};
use reqwest::{Client, ClientBuilder, Url};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashSet, VecDeque};
use std::fs::{self, File};
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::signal;
use tokio::sync::Semaphore;
use tokio::time::sleep;

const APP_NAME: &str = "BlazeFuzz";
const APP_VERSION: &str = "2.0.1";
const DEFAULT_WORDLIST: &str = "/usr/share/wordlists/dirb/common.txt";

const WILDCARD_SAMPLE_SIZE: usize = 10;
const ADAPTIVE_COOLDOWN_SECS: u64 = 5;

// =====================================================================
// ARGUMENTS
// =====================================================================

#[derive(Parser, Debug)]
#[command(name = "blazefuzz")]
#[command(about = "Fast web content discovery fuzzer")]
#[command(version = APP_VERSION)]
struct Args {
    /// Target URL. Must contain FUZZ.
    #[arg(short = 'u', long, required = true)]
    url: String,

    /// Wordlist file or comma-separated words
    #[arg(short = 'w', long, default_value = DEFAULT_WORDLIST)]
    wordlist: String,

    /// Extensions: php,html,txt
    #[arg(short = 'x', long)]
    extensions: Option<String>,

    /// Maximum concurrent requests
    #[arg(short = 't', long, default_value_t = 200)]
    threads: usize,

    /// Delay between requests in milliseconds
    #[arg(long, default_value_t = 0)]
    delay_ms: u64,

    /// Recursion depth
    #[arg(short = 'd', long, default_value_t = 0)]
    depth: usize,

    /// Include only these status codes
    #[arg(short = 's', long = "status-codes", value_delimiter = ',')]
    status_codes: Option<Vec<u16>>,

    /// Exclude response sizes
    #[arg(long = "filter-size", value_delimiter = ',')]
    filter_size: Option<Vec<usize>>,

    /// Exclude status codes
    #[arg(long = "filter-status", value_delimiter = ',')]
    filter_status: Option<Vec<u16>>,

    /// Exclude word counts
    #[arg(long = "filter-words", value_delimiter = ',')]
    filter_words: Option<Vec<usize>>,

    /// Positive regex filter
    #[arg(long = "filter-regex")]
    filter_regex: Option<String>,

    /// Output file
    #[arg(short = 'o', long)]
    output: Option<String>,

    /// Output format: json or csv
    #[arg(long, default_value = "json")]
    format: String,

    /// Request timeout in seconds
    #[arg(long, default_value_t = 10)]
    timeout: u64,

    /// Follow redirects
    #[arg(long, default_value_t = true)]
    follow_redirects: bool,

    /// Custom User-Agent
    #[arg(long = "user-agent")]
    user_agent: Option<String>,

    /// HTTP proxy
    #[arg(long)]
    proxy: Option<String>,

    /// Cookies
    #[arg(long)]
    cookies: Option<String>,

    /// Custom HTTP header
    #[arg(
        short = 'H',
        long = "header",
        value_parser = parse_header
    )]
    headers: Vec<(String, String)>,

    /// Quiet mode
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Adaptive throttling
    #[arg(long, default_value_t = true)]
    adaptive: bool,

    /// Disable wildcard detection
    #[arg(long)]
    no_wildcard_detection: bool,
}

// =====================================================================
// HEADER PARSER
// =====================================================================

fn parse_header(input: &str) -> Result<(String, String), String> {
    let (key, value) = input
        .split_once(':')
        .ok_or_else(|| "Header must be in KEY: VALUE format".to_string())?;

    let key = key.trim();
    let value = value.trim();

    if key.is_empty() {
        return Err("Header name is empty".to_string());
    }

    if value.is_empty() {
        return Err("Header value is empty".to_string());
    }

    HeaderName::from_bytes(key.as_bytes())
        .map_err(|e| format!("Invalid header name: {e}"))?;

    HeaderValue::from_str(value)
        .map_err(|e| format!("Invalid header value: {e}"))?;

    Ok((key.to_string(), value.to_string()))
}

// =====================================================================
// RESULT
// =====================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FuzzResult {
    url: String,
    status: u16,
    size: usize,
    words: usize,
    lines: usize,
    content_type: String,
    time_ms: u128,
    location: String,
    method: String,

    #[serde(skip)]
    body_hash: String,

    #[serde(skip)]
    regex_match: bool,
}

impl FuzzResult {
    fn display(&self) -> String {
        let status = match self.status {
            200..=299 => format!("{}", self.status).green(),
            300..=399 => format!("{}", self.status).yellow(),
            400..=499 => format!("{}", self.status).red(),
            500..=599 => format!("{}", self.status).purple(),
            _ => format!("{}", self.status).white(),
        };

        let size = if self.size >= 1_000_000 {
            format!("{:.1}MB", self.size as f64 / 1_000_000.0)
        } else if self.size >= 1_000 {
            format!("{:.1}KB", self.size as f64 / 1_000.0)
        } else {
            format!("{}B", self.size)
        };

        format!(
            "{}  {:>8}  {:>7}  {:>7}  {:>7}  {}",
            status,
            size,
            self.words,
            self.lines,
            format!("{}ms", self.time_ms).cyan(),
            self.url
        )
    }
}

// =====================================================================
// CONFIG
// =====================================================================

#[derive(Debug, Clone)]
struct RequestConfig {
    url_template: String,
    extensions: Vec<String>,
    wordlist: Vec<String>,

    threads: usize,
    delay: Duration,
    depth: usize,

    status_codes: Option<Vec<u16>>,
    filter_size: Option<Vec<usize>>,
    filter_status: Option<Vec<u16>>,
    filter_words: Option<Vec<usize>>,
    filter_regex: Option<Regex>,

    timeout: Duration,
    follow_redirects: bool,

    user_agent: Option<String>,
    proxy: Option<String>,
    headers: Vec<(String, String)>,
    cookies: Option<String>,

    quiet: bool,
    adaptive: bool,
    wildcard_detection: bool,

    output: Option<String>,
    format: String,
}

// =====================================================================
// ADAPTIVE CONTROLLER
// =====================================================================

struct AdaptiveController {
    current_threads: Arc<AtomicUsize>,
    last_429: Arc<Mutex<Instant>>,
    error_count: Arc<AtomicUsize>,
    total_requests: Arc<AtomicUsize>,
}

impl AdaptiveController {
    fn new(initial_threads: usize) -> Self {
        Self {
            current_threads: Arc::new(
                AtomicUsize::new(initial_threads.max(1)),
            ),

            last_429: Arc::new(Mutex::new(
                Instant::now()
                    - Duration::from_secs(ADAPTIVE_COOLDOWN_SECS),
            )),

            error_count: Arc::new(AtomicUsize::new(0)),
            total_requests: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn record_request(&self) {
        self.total_requests
            .fetch_add(1, Ordering::Relaxed);
    }

    fn record_error(&self, status: u16) {
        if status == 429 {
            if let Ok(mut last) = self.last_429.lock() {
                if last.elapsed()
                    > Duration::from_secs(ADAPTIVE_COOLDOWN_SECS)
                {
                    *last = Instant::now();

                    let current =
                        self.current_threads.load(Ordering::Relaxed);

                    let reduced = (current / 2).max(1);

                    if reduced < current {
                        self.current_threads
                            .store(reduced, Ordering::Relaxed);

                        eprintln!(
                            "{}",
                            format!(
                                "⚠ 429 received: concurrency {} → {}",
                                current, reduced
                            )
                            .yellow()
                        );
                    }
                }
            }
        } else if (500..=599).contains(&status) {
            let count = self
                .error_count
                .fetch_add(1, Ordering::Relaxed)
                + 1;

            if count >= 10 {
                let current =
                    self.current_threads.load(Ordering::Relaxed);

                let reduced =
                    ((current as f64) * 0.75).round() as usize;

                self.current_threads
                    .store(reduced.max(1), Ordering::Relaxed);

                self.error_count.store(0, Ordering::Relaxed);
            }
        }
    }

    fn should_pause(&self) -> bool {
        self.last_429
            .lock()
            .map(|last| last.elapsed() < Duration::from_secs(1))
            .unwrap_or(false)
    }
}

// =====================================================================
// WILDCARD DETECTOR
// =====================================================================

#[derive(Debug)]
struct WildcardSignature {
    size: usize,
    words: usize,
    body_hash: String,
    status: u16,
}

struct WildcardDetector {
    signatures: Vec<WildcardSignature>,
    enabled: bool,
}

impl WildcardDetector {
    fn new(enabled: bool) -> Self {
        Self {
            signatures: Vec::with_capacity(WILDCARD_SAMPLE_SIZE),
            enabled,
        }
    }

    fn collect_sample(&mut self, result: &FuzzResult) {
        if !self.enabled {
            return;
        }

        if self.signatures.len() >= WILDCARD_SAMPLE_SIZE {
            return;
        }

        self.signatures.push(WildcardSignature {
            size: result.size,
            words: result.words,
            body_hash: result.body_hash.clone(),
            status: result.status,
        });
    }

    fn is_wildcard(&self, result: &FuzzResult) -> bool {
        if !self.enabled || self.signatures.is_empty() {
            return false;
        }

        let matches = self
            .signatures
            .iter()
            .filter(|sample| {
                let size_diff =
                    (sample.size as f64 - result.size as f64).abs()
                        / sample.size.max(1) as f64;

                sample.status == result.status
                    && sample.words == result.words
                    && sample.body_hash == result.body_hash
                    && size_diff < 0.05
            })
            .count();

        let ratio =
            matches as f64 / self.signatures.len() as f64;

        ratio >= 0.8
    }

    fn is_calibrated(&self) -> bool {
        self.signatures.len() >= WILDCARD_SAMPLE_SIZE
    }
}

// =====================================================================
// BLAZEFUZZ
// =====================================================================

struct BlazeFuzz {
    config: RequestConfig,

    results: Arc<Mutex<Vec<FuzzResult>>>,

    controller: AdaptiveController,

    client: Client,

    wildcard: Arc<Mutex<WildcardDetector>>,

    discovered_dirs: Arc<Mutex<HashSet<String>>>,

    queue: Arc<Mutex<VecDeque<(String, usize)>>>,

    progress_bar: ProgressBar,

    start_time: Instant,

    active_workers: Arc<AtomicUsize>,

    shutdown: Arc<AtomicBool>,
}

// =====================================================================
// CONSTRUCTOR
// =====================================================================

impl BlazeFuzz {
    fn new(
        config: RequestConfig,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut headers = HeaderMap::new();

        headers.insert(
            USER_AGENT,
            HeaderValue::from_static(
                "Mozilla/5.0 (X11; Linux x86_64) \
                 AppleWebKit/537.36 \
                 (KHTML, like Gecko) \
                 Chrome/128.0.0.0 Safari/537.36",
            ),
        );

        headers.insert(
            "Accept",
            HeaderValue::from_static("*/*"),
        );

        headers.insert(
            "Accept-Language",
            HeaderValue::from_static("en-US,en;q=0.5"),
        );

        // Custom headers
        for (key, value) in &config.headers {
            let name =
                HeaderName::from_bytes(key.as_bytes())?;

            let value =
                HeaderValue::from_str(value)?;

            headers.insert(name, value);
        }

        // Custom User-Agent
        if let Some(ua) = &config.user_agent {
            headers.insert(
                USER_AGENT,
                HeaderValue::from_str(ua)?,
            );
        }

        let mut builder = ClientBuilder::new()
            .default_headers(headers)
            .timeout(config.timeout)
            .pool_max_idle_per_host(
                config.threads.max(64),
            )
            .tcp_keepalive(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(90))
            .http1_only();

        // Redirects
        if config.follow_redirects {
            builder = builder.redirect(
                reqwest::redirect::Policy::limited(10),
            );
        } else {
            builder = builder.redirect(
                reqwest::redirect::Policy::none(),
            );
        }

        // Proxy
        if let Some(proxy) = &config.proxy {
            builder =
                builder.proxy(reqwest::Proxy::all(proxy)?);
        }

        let client = builder.build()?;

        // Progress bar
        let progress_bar = ProgressBar::new(0);

        progress_bar.set_style(
            ProgressStyle::default_bar()
                .template(
                    "{spinner:.green} \
                     [{elapsed_precise}] \
                     [{bar:40.cyan/blue}] \
                     {pos}/{len} \
                     ({per_sec}) \
                     {msg}",
                )?
                .progress_chars("█▓▒░"),
        );

        progress_bar.set_message("Initializing...");

        let threads = config.threads.max(1);

        Ok(Self {
            results: Arc::new(Mutex::new(Vec::new())),

            controller:
                AdaptiveController::new(threads),

            client,

            wildcard: Arc::new(
                Mutex::new(
                    WildcardDetector::new(
                        config.wildcard_detection,
                    ),
                ),
            ),

            discovered_dirs: Arc::new(
                Mutex::new(HashSet::new()),
            ),

            queue: Arc::new(
                Mutex::new(VecDeque::new()),
            ),

            progress_bar,

            start_time: Instant::now(),

            active_workers: Arc::new(
                AtomicUsize::new(0),
            ),

            shutdown: Arc::new(
                AtomicBool::new(false),
            ),

            config,
        })
    }

    // =================================================================
    // BASE URL
    // =================================================================

    fn base_url(&self) -> String {
        self.config
            .url_template
            .replace("FUZZ", "")
            .trim_end_matches('/')
            .to_string()
    }

    // =================================================================
    // BUILD URLS
    // =================================================================

    fn build_urls(
        &self,
        base_path: &str,
        words: &[String],
    ) -> Vec<String> {
        let mut urls = Vec::new();

        let base = self.base_url();

        let base = if base.ends_with('/') {
            base
        } else {
            format!("{base}/")
        };

        let path = base_path.trim_matches('/');

        let full_base = if path.is_empty() {
            base
        } else {
            format!("{base}{path}/")
        };

        for word in words {
            let word = word.trim();

            if word.is_empty() {
                continue;
            }

            urls.push(format!("{full_base}{word}"));

            for ext in &self.config.extensions {
                urls.push(format!(
                    "{full_base}{word}.{ext}"
                ));
            }
        }

        urls
    }

    // =================================================================
    // BODY HASH
    // =================================================================

    fn hash_body(body: &str) -> String {
        let mut hasher = DefaultHasher::new();

        body.hash(&mut hasher);

        format!("{:016x}", hasher.finish())
    }

    // =================================================================
    // SEND REQUEST
    // =================================================================

    async fn send_request(
        &self,
        url: &str,
    ) -> Result<
        FuzzResult,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        // Delay
        if self.config.delay > Duration::ZERO {
            sleep(self.config.delay).await;
        }

        let start = Instant::now();

        let parsed_url = Url::parse(url)?;

        let mut request =
            self.client.get(parsed_url);

        // Cookies
        if let Some(cookie) =
            &self.config.cookies
        {
            request =
                request.header(
                    "Cookie",
                    cookie,
                );
        }

        let response =
            request.send().await?;

        let status =
            response.status().as_u16();

        let headers =
            response.headers().clone();

        let content_type = headers
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();

        let location = headers
            .get("location")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();

        let body =
            response.text().await?;

        let elapsed =
            start.elapsed();

        let size =
            body.len();

        let words =
            body.split_whitespace().count();

        let lines =
            body.lines().count();

        let body_hash =
            Self::hash_body(&body);

        // Regex
        let regex_match =
            self.config
                .filter_regex
                .as_ref()
                .map(|regex| regex.is_match(&body))
                .unwrap_or(true);

        Ok(FuzzResult {
            url: url.to_string(),
            status,
            size,
            words,
            lines,
            content_type,
            time_ms: elapsed.as_millis(),
            location,
            method: "GET".to_string(),

            body_hash,
            regex_match,
        })
    }

    // =================================================================
    // FILTER
    // =================================================================

    fn should_include(
        &self,
        result: &FuzzResult,
    ) -> bool {
        // Include status
        if let Some(include) =
            &self.config.status_codes
        {
            if !include.contains(&result.status) {
                return false;
            }
        }

        // Exclude status
        if let Some(exclude) =
            &self.config.filter_status
        {
            if exclude.contains(&result.status) {
                return false;
            }
        }

        // Exclude size
        if let Some(sizes) =
            &self.config.filter_size
        {
            if sizes.contains(&result.size) {
                return false;
            }
        }

        // Exclude words
        if let Some(words) =
            &self.config.filter_words
        {
            if words.contains(&result.words) {
                return false;
            }
        }

        // Regex
        if !result.regex_match {
            return false;
        }

        true
    }

    // =================================================================
    // ENQUEUE RECURSION
    // =================================================================

    fn enqueue_recursive(
        &self,
        dir_url: &str,
        depth: usize,
    ) {
        if depth >= self.config.depth {
            return;
        }

        if self.shutdown.load(Ordering::Relaxed) {
            return;
        }

        let dir =
            dir_url.trim_end_matches('/');

        let dir_clean =
            format!("{dir}/");

        // Duplicate check
        if let Ok(mut discovered) =
            self.discovered_dirs.lock()
        {
            if !discovered.insert(
                dir_clean.clone(),
            ) {
                return;
            }
        }

        let base_path =
            Url::parse(&self.base_url())
                .ok()
                .and_then(|base| {
                    Url::parse(&dir_clean)
                        .ok()
                        .and_then(|dir| {
                            dir.path()
                                .strip_prefix(
                                    base.path(),
                                )
                                .map(|path| {
                                    path.trim_matches(
                                        '/',
                                    )
                                    .to_string()
                                })
                        })
                })
                .unwrap_or_default();

        let urls =
            self.build_urls(
                &base_path,
                &self.config.wordlist,
            );

        if let Ok(mut queue) =
            self.queue.lock()
        {
            for url in urls {
                queue.push_back(
                    (url, depth),
                );
            }
        }
    }

    // =================================================================
    // WORKER
    // =================================================================

    async fn worker(
        self: Arc<Self>,
        semaphore: Arc<Semaphore>,
    ) {
        loop {
            if self.shutdown.load(
                Ordering::Relaxed,
            ) {
                break;
            }

            // Get task
            let task = self
                .queue
                .lock()
                .ok()
                .and_then(|mut queue| {
                    queue.pop_front()
                });

            let Some((url, depth)) = task
            else {
                let active =
                    self.active_workers
                        .load(Ordering::Relaxed);

                let empty =
                    self.queue
                        .lock()
                        .map(|queue| queue.is_empty())
                        .unwrap_or(true);

                if active == 0 && empty {
                    break;
                }

                sleep(
                    Duration::from_millis(10),
                )
                .await;

                continue;
            };

            // Semaphore
            let _permit =
                match semaphore.acquire().await {
                    Ok(permit) => permit,
                    Err(_) => break,
                };

            self.active_workers
                .fetch_add(
                    1,
                    Ordering::Relaxed,
                );

            // Adaptive pause
            if self.config.adaptive
                && self.controller.should_pause()
            {
                sleep(
                    Duration::from_millis(250),
                )
                .await;
            }

            match self.send_request(&url).await {
                Ok(result) => {
                    self.controller
                        .record_request();

                    self.progress_bar.inc(1);

                    // Adaptive controller
                    if self.config.adaptive {
                        self.controller
                            .record_error(
                                result.status,
                            );
                    }

                    // Wildcard detection
                    let is_wildcard =
                        self.wildcard
                            .lock()
                            .map(|wc| {
                                wc.is_calibrated()
                                    && wc.is_wildcard(
                                        &result,
                                    )
                            })
                            .unwrap_or(false);

                    // Result
                    if !is_wildcard
                        && result.status != 404
                        && self.should_include(
                            &result,
                        )
                    {
                        if !self.config.quiet {
                            println!(
                                "{}",
                                result.display()
                            );
                        }

                        if let Ok(
                            mut results,
                        ) = self.results.lock()
                        {
                            results.push(
                                result.clone(),
                            );

                            self.progress_bar
                                .set_message(
                                    format!(
                                        "{} hits",
                                        results.len()
                                    ),
                                );
                        }

                        // Recursion
                        if self.config.depth > 0
                            && depth
                                < self.config.depth
                            && result.status
                                == 200
                        {
                            self.enqueue_recursive(
                                &result.url,
                                depth + 1,
                            );
                        }
                    }
                }

                Err(error) => {
                    self.progress_bar
                        .inc(1);

                    if !self.config.quiet {
                        eprintln!(
                            "{} {}",
                            "[ERR]".red(),
                            error
                        );
                    }
                }
            }

            self.active_workers
                .fetch_sub(
                    1,
                    Ordering::Relaxed,
                );
        }
    }

    // =================================================================
    // WILDCARD CALIBRATION
    // =================================================================

    async fn calibrate_wildcard(
        &self,
    ) {
        if !self.config.wildcard_detection {
            return;
        }

        let random_paths = [
            "nonexistent_abcdef_123456",
            "this_does_not_exist_xyz789",
            "random_path_qwerty_000000",
            "404_test_page_zxy_999999",
            "invalid_entry_aaaaaa_000001",
            "nope_never_exists_bbbb_02",
            "zzzzz_ghost_page_cccc_03",
            "void_empty_dddd_000004",
            "missing_eeee_555555",
            "gone_ffff_666666",
        ];

        let base =
            format!(
                "{}/",
                self.base_url()
                    .trim_end_matches('/')
            );

        for path in random_paths {
            if self.shutdown.load(
                Ordering::Relaxed,
            ) {
                break;
            }

            let url =
                format!("{base}{path}");

            match self
                .send_request(&url)
                .await
            {
                Ok(result) => {
                    if let Ok(
                        mut wildcard,
                    ) = self.wildcard.lock()
                    {
                        wildcard
                            .collect_sample(
                                &result,
                            );
                    }
                }

                Err(_) => {}
            }
        }

        let calibrated =
            self.wildcard
                .lock()
                .map(|wc| wc.is_calibrated())
                .unwrap_or(false);

        if calibrated
            && !self.config.quiet
        {
            println!(
                "{}",
                "✓ Wildcard signature calibrated"
                    .green()
            );
        }
    }

    // =================================================================
    // RUN
    // =================================================================

    async fn run(
        self: &Arc<Self>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let urls =
            self.build_urls(
                "/",
                &self.config.wordlist,
            );

        {
            let mut queue =
                self.queue
                    .lock()
                    .map_err(
                        |_| "queue lock poisoned",
                    )?;

            for url in urls {
                queue.push_back(
                    (url, 0),
                );
            }
        }

        let total =
            self.queue
                .lock()
                .map(|queue| queue.len())
                .unwrap_or(0);

        self.progress_bar
            .set_length(
                total as u64,
            );

        // Wildcard calibration
        self.calibrate_wildcard()
            .await;

        let worker_count =
            self.config
                .threads
                .clamp(1, 500);

        let semaphore =
            Arc::new(
                Semaphore::new(
                    worker_count,
                ),
            );

        let mut handles =
            Vec::with_capacity(
                worker_count,
            );

        // Workers
        for _ in 0..worker_count {
            let fuzzer =
                Arc::clone(self);

            let semaphore =
                Arc::clone(
                    &semaphore,
                );

            handles.push(
                tokio::spawn(
                    async move {
                        fuzzer
                            .worker(
                                semaphore,
                            )
                            .await;
                    },
                ),
            );
        }

        // Wait
        for handle in handles {
            let _ = handle.await;
        }

        self.progress_bar
            .finish_with_message(
                "Done",
            );

        // Output
        self.output_results()?;

        // Summary
        let elapsed =
            self.start_time.elapsed();

        let total_requests =
            self.controller
                .total_requests
                .load(Ordering::Relaxed);

        let found =
            self.results
                .lock()
                .map(|results| results.len())
                .unwrap_or(0);

        let rate =
            if elapsed.as_secs_f64() > 0.0 {
                total_requests as f64
                    / elapsed.as_secs_f64()
            } else {
                0.0
            };

        if !self.config.quiet {
            println!();

            println!(
                "{}",
                "────────────────────────────────────────"
                    .cyan()
            );

            println!(
                "{} {:.2}s | {} req | {} found | {:.0} req/s",
                "✓ Scan complete in".green(),
                elapsed.as_secs_f64(),
                total_requests,
                found.to_string().green(),
                rate
            );

            println!(
                "{}",
                "────────────────────────────────────────"
                    .cyan()
            );
        }

        Ok(())
    }

    // =================================================================
    // OUTPUT
    // =================================================================

    fn output_results(
        &self,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let results =
            self.results
                .lock()
                .map_err(
                    |_| "results lock poisoned",
                )?;

        let Some(output) =
            &self.config.output
        else {
            return Ok(());
        };

        match self.config.format.as_str() {
            "json" => {
                let json =
                    serde_json::to_string_pretty(
                        &*results,
                    )?;

                fs::write(
                    output,
                    json,
                )?;
            }

            "csv" => {
                let mut writer =
                    csv::Writer::from_path(
                        output,
                    )?;

                writer.write_record([
                    "url",
                    "status",
                    "size",
                    "words",
                    "lines",
                    "content_type",
                    "time_ms",
                    "location",
                    "method",
                ])?;

                for result in results.iter() {
                    writer.write_record([
                        result.url.as_str(),
                        &result.status.to_string(),
                        &result.size.to_string(),
                        &result.words.to_string(),
                        &result.lines.to_string(),
                        result.content_type.as_str(),
                        &result.time_ms.to_string(),
                        result.location.as_str(),
                        result.method.as_str(),
                    ])?;
                }

                writer.flush()?;
            }

            other => {
                return Err(
                    format!(
                        "Unsupported format '{}'. Use json or csv.",
                        other
                    )
                    .into(),
                );
            }
        }

        if !self.config.quiet {
            println!(
                "{} {}",
                "📄 Results saved to".green(),
                output.cyan()
            );
        }

        Ok(())
    }
}

// =====================================================================
// WORDLIST
// =====================================================================

fn load_wordlist(
    input: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let path =
        Path::new(input);

    if path.is_file() {
        let file =
            File::open(path)?;

        let reader =
            BufReader::new(file);

        let words =
            reader
                .lines()
                .map_while(Result::ok)
                .map(|line| {
                    line.trim()
                        .to_string()
                })
                .filter(|line| {
                    !line.is_empty()
                        && !line.starts_with('#')
                })
                .collect();

        Ok(words)
    } else {
        let words =
            input
                .split(',')
                .map(str::trim)
                .filter(|word| {
                    !word.is_empty()
                })
                .map(ToOwned::to_owned)
                .collect();

        Ok(words)
    }
}

// =====================================================================
// SIGNAL HANDLER
// =====================================================================

async fn wait_for_shutdown(
    shutdown: Arc<AtomicBool>,
) {
    #[cfg(unix)]
    {
        let mut term_signal =
            signal::unix::signal(
                signal::unix::SignalKind::terminate(),
            )
            .ok();

        let mut quit_signal =
            signal::unix::signal(
                signal::unix::SignalKind::quit(),
            )
            .ok();

        tokio::select! {
            _ = signal::ctrl_c() => {
                shutdown.store(
                    true,
                    Ordering::Relaxed,
                );

                eprintln!(
                    "\n{}",
                    "Received SIGINT, shutting down..."
                        .yellow()
                );
            }

            _ = async {
                if let Some(signal) =
                    term_signal.as_mut()
                {
                    signal.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                shutdown.store(
                    true,
                    Ordering::Relaxed,
                );

                eprintln!(
                    "\n{}",
                    "Received SIGTERM, shutting down..."
                        .yellow()
                );
            }

            _ = async {
                if let Some(signal) =
                    quit_signal.as_mut()
                {
                    signal.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                shutdown.store(
                    true,
                    Ordering::Relaxed,
                );

                eprintln!(
                    "\n{}",
                    "Received SIGQUIT, shutting down..."
                        .yellow()
                );
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ =
            signal::ctrl_c().await;

        shutdown.store(
            true,
            Ordering::Relaxed,
        );

        eprintln!(
            "\n{}",
            "Received Ctrl+C, shutting down..."
                .yellow()
        );
    }
}

// =====================================================================
// MAIN
// =====================================================================

#[tokio::main]
async fn main(
) -> Result<(), Box<dyn std::error::Error>> {
    let args =
        Args::parse();

    // ---------------------------------------------------------------
    // Validation
    // ---------------------------------------------------------------

    if args.threads == 0 {
        return Err(
            "threads must be greater than zero"
                .into(),
        );
    }

    if !args.url.contains("FUZZ") {
        eprintln!(
            "{} Target URL must contain {}",
            "[!]".red(),
            "FUZZ".yellow()
        );

        std::process::exit(1);
    }

    // ---------------------------------------------------------------
    // Banner
    // ---------------------------------------------------------------

    println!(
        "{} {} {} {}\n",
        "⚡".bold(),
        APP_NAME.bold().cyan(),
        "v".dimmed(),
        APP_VERSION.dimmed()
    );

    println!(
        "  {} {}",
        "Target:".dimmed(),
        args.url.cyan()
    );

    println!(
        "  {} {}",
        "Wordlist:".dimmed(),
        args.wordlist.yellow()
    );

    println!(
        "  {} {}",
        "Threads:".dimmed(),
        args.threads
    );

    if let Some(ext) =
        &args.extensions
    {
        println!(
            "  {} {}",
            "Extensions:".dimmed(),
            ext.yellow()
        );
    }

    if args.depth > 0 {
        println!(
            "  {} {}",
            "Recursion depth:".dimmed(),
            args.depth
        );
    }

    println!();

    // ---------------------------------------------------------------
    // Regex
    // ---------------------------------------------------------------

    let filter_regex =
        args.filter_regex
            .as_deref()
            .map(Regex::new)
            .transpose()?;

    // ---------------------------------------------------------------
    // Wordlist
    // ---------------------------------------------------------------

    let wordlist =
        load_wordlist(
            &args.wordlist,
        )?;

    if wordlist.is_empty() {
        return Err(
            "Wordlist is empty."
                .into(),
        );
    }

    // ---------------------------------------------------------------
    // Extensions
    // ---------------------------------------------------------------

    let extensions =
        args.extensions
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|ext| {
                !ext.is_empty()
            })
            .map(|ext| {
                ext.trim_start_matches('.')
                    .to_string()
            })
            .collect::<Vec<_>>();

    // ---------------------------------------------------------------
    // Format
    // ---------------------------------------------------------------

    let format =
        args.format.to_lowercase();

    if format != "json"
        && format != "csv"
    {
        return Err(
            "format must be json or csv"
                .into(),
        );
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    let config =
        RequestConfig {
            url_template: args.url,

            extensions,

            wordlist,

            threads: args.threads,

            delay: Duration::from_millis(
                args.delay_ms,
            ),

            depth: args.depth,

            status_codes:
                args.status_codes,

            filter_size:
                args.filter_size,

            filter_status:
                args.filter_status,

            filter_words:
                args.filter_words,

            filter_regex,

            timeout:
                Duration::from_secs(
                    args.timeout.max(1),
                ),

            follow_redirects:
                args.follow_redirects,

            user_agent:
                args.user_agent,

            proxy:
                args.proxy,

            headers:
                args.headers,

            cookies:
                args.cookies,

            quiet:
                args.quiet,

            adaptive:
                args.adaptive,

            wildcard_detection:
                !args.no_wildcard_detection,

            output:
                args.output,

            format,
        };

    // ---------------------------------------------------------------
    // Fuzzer
    // ---------------------------------------------------------------

    let fuzzer =
        Arc::new(
            BlazeFuzz::new(
                config,
            )?,
        );

    // ---------------------------------------------------------------
    // Signal task
    //
    // IMPORTANT:
    // `&mut signal_task` prevents the JoinHandle from being moved.
    // ---------------------------------------------------------------

    let shutdown =
        Arc::clone(
            &fuzzer.shutdown,
        );

    let mut signal_task =
        tokio::spawn(
            wait_for_shutdown(
                shutdown,
            ),
        );

    tokio::select! {
        result = fuzzer.run() => {
            signal_task.abort();
            result?;
        }

        _ = &mut signal_task => {
            // Signal handler finished.
        }
    }

    Ok(())
}

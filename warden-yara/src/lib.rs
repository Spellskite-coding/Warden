mod config;
mod fanotify_monitor;
mod rules;
mod scan;

pub use config::YaraConfig;
pub use fanotify_monitor::run;
pub use rules::compile as compile_rules;
pub use scan::{scan_paths, scan_paths_with, ScanMatch};

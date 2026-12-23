//! ProGuard/R8 mapping support, keep-rule generation and `takya-report.json`.

#![forbid(unsafe_code)]

mod error;
mod parser;
mod report;
mod rules;

pub use error::{MappingError, Result};
pub use parser::{
    ClassMapping, MappingFile, MemberMapping, MethodMapping, descriptor_to_dotted,
    dotted_to_descriptor, package_of, parse_mapping,
};
pub use report::{
    DexStats, IntegrityDexHash, IntegrityStats, PolymorphismStats, ReportWarning, ResourceStats,
    TakyaReport, read_report, write_report,
};
pub use rules::generate_keep_rules;

//! Optional stripping of `SourceFile` and DEX debug info. Both flags default off
//! so Crashlytics / mapping line numbers stay intact unless the user opts in.

use takya_dex::NO_INDEX;

use crate::error::Result;
use crate::pass::{Pass, PassContext, PassReport};

/// Remove `SourceFile` and/or `debug_info_item` records when configured.
#[derive(Debug, Default)]
pub struct StripDebugPass;

impl Pass for StripDebugPass {
    fn name(&self) -> &'static str {
        "strip-debug"
    }

    fn run(&self, ctx: &mut PassContext<'_>) -> Result<PassReport> {
        if !ctx.config.strip_source_file && !ctx.config.strip_debug_info {
            return Ok(PassReport {
                name: "strip-debug".into(),
                changed: false,
                encrypted: 0,
                excluded: 0,
            });
        }
        let mut changed = false;
        for class in &mut ctx.dex.classes {
            if ctx.config.strip_source_file && class.source_file_idx != NO_INDEX {
                class.source_file_idx = NO_INDEX;
                changed = true;
            }
            if ctx.config.strip_debug_info
                && let Some(data) = class.class_data.as_mut()
            {
                for method in data
                    .direct_methods
                    .iter_mut()
                    .chain(data.virtual_methods.iter_mut())
                {
                    if let Some(code) = method.code.as_mut()
                        && code.debug_info.take().is_some()
                    {
                        changed = true;
                    }
                }
            }
        }
        if changed {
            ctx.report.notes.push(format!(
                "{}: stripped source_file={} debug_info={}",
                ctx.dex_name, ctx.config.strip_source_file, ctx.config.strip_debug_info
            ));
        }
        Ok(PassReport {
            name: "strip-debug".into(),
            changed,
            encrypted: 0,
            excluded: 0,
        })
    }
}

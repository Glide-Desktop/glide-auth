use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ort::environment::Environment;
use ort::session::Session;
use ort::session::builder::GraphOptimizationLevel;

use super::BiometricError;

static ORT_INIT: OnceLock<Result<Environment, String>> = OnceLock::new();

const SYSTEM_LIBRARIES: [&str; 4] = [
    "/usr/lib/glide/face/libonnxruntime.so",
    "/usr/lib/libonnxruntime.so",
    "/usr/lib64/libonnxruntime.so",
    "/usr/local/lib/libonnxruntime.so",
];

fn library_candidates() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = SYSTEM_LIBRARIES.iter().map(PathBuf::from).collect();
    if cfg!(debug_assertions) {
        candidates.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("lib").join("libonnxruntime.so"));
    }
    candidates
}

#[must_use]
pub fn library() -> Option<PathBuf> {
    library_candidates().into_iter().find(|candidate| candidate.exists())
}

pub fn init_ort() -> Result<&'static Environment, BiometricError> {
    ORT_INIT
        .get_or_init(|| {
            let Some(lib) = library() else {
                return Err("ONNX Runtime is not installed (libonnxruntime.so)".to_string());
            };
            let lib = lib.to_string_lossy().to_string();
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            let result = std::panic::catch_unwind(|| {
                let builder = ort::init_from(&lib).map_err(|e| e.to_string())?;
                builder.with_name("glide-face").build().map_err(|e| e.to_string())
            });
            std::panic::set_hook(previous);
            match result {
                Ok(r) => r.map_err(|e| format!("failed to initialize ONNX Runtime environment: {e}")),
                Err(panic) => {
                    let msg = panic
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_string()))
                        .unwrap_or_else(|| "unknown error".into());
                    Err(format!("failed to load ONNX Runtime library ({lib}): {msg}"))
                }
            }
        })
        .as_ref()
        .map_err(|e| BiometricError::Init(e.clone()))
}

pub fn build_session(model: &[u8], name: &str) -> Result<Session, BiometricError> {
    let environment = init_ort()?;
    let build = || -> ort::Result<Session> {
        Session::builder(environment)?
            .with_optimization_level(GraphOptimizationLevel::Level2)?
            .with_intra_threads(2)?
            .with_inter_threads(1)?
            .with_intra_op_spinning(false)?
            .with_inter_op_spinning(false)?
            .commit_from_memory(model)
    };
    build().map_err(|e| BiometricError::Init(format!("failed to create {name} session: {e}")))
}

pub fn run_session(
    session: &mut Session, input_name: &str, shape: [usize; 4], data: Vec<f32>, outputs: &[&str], model: &str,
) -> Result<Vec<Vec<f32>>, BiometricError> {
    let wrap = |e: ort::Error| BiometricError::Inference(format!("{model} inference failed: {e}"));
    let tensor = ort::value::Tensor::from_array((shape.to_vec(), data.into_boxed_slice())).map_err(wrap)?;
    let inputs = ort::inputs![input_name => tensor];
    let result = session.run(inputs).map_err(wrap)?;
    outputs
        .iter()
        .map(|name| {
            let value = result
                .get(*name)
                .ok_or_else(|| BiometricError::Inference(format!("{model}: missing output {name}")))?;
            let (_, slice) = value.try_extract_tensor::<f32>().map_err(wrap)?;
            Ok(slice.to_vec())
        })
        .collect()
}

use crate::{config, program::Program};
use async_openai::types::{
    ChatCompletionRequestMessage, CreateChatCompletionRequest, 
    CreateChatCompletionResponse, ResponseFormat,
};
use eyre::Result;

use self::prompt::Prompt;

pub mod openai;
pub mod dmx;
pub mod opencode;
pub mod prompt;

pub trait Handler {
    /// generate programs via a prefix string
    fn generate_by_str(&self, prefix: &str) -> eyre::Result<Vec<Program>>;

    /// generate programs via a formatted prompt
    fn generate(&self, prompt: &Prompt) -> eyre::Result<Vec<Program>>;

    /// infill programs via the context of inserting location (i.e., prefix and suffix)
    /// (deprecated)
    fn infill_by_str(&self, prefix: &str, suffix: &str) -> eyre::Result<Vec<String>>;

    /// infill programs via a formatted prompt
    /// (deprecated)
    fn infill(&self, prompt: &Prompt) -> eyre::Result<Vec<String>>;
}

/// Create a handler based on the configured LLM provider
pub fn create_handler() -> Box<dyn Handler> {
    if config::is_provider_dmx() {
        log::info!("Creating DMX handler");
        Box::<dmx::DMXHandler>::default()
    } else if config::is_provider_openai() {
        log::info!("Creating OpenAI handler");
        Box::<openai::OpenAIHanler>::default()
    } else if config::is_provider_opencode() {
        log::info!("Creating OpenCode handler");
        Box::<opencode::OpenCodeHandler>::default()
    } else {
        let provider = config::get_llm_provider();
        panic!(
            "Unknown provider: {}. Supported: 'openai', 'dmx', 'opencode'",
            provider
        );
    }
}

/// Create a chat request using the configured LLM provider
/// This function automatically delegates to the appropriate provider (OpenAI, DMX, or OpenCode)
/// based on the PROVIDER environment variable.
/// Uses the default model configured for the provider.
pub fn create_chat_request(
    msgs: Vec<ChatCompletionRequestMessage>,
    stop: Option<String>,
    response_format: Option<ResponseFormat>,
) -> Result<CreateChatCompletionRequest> {
    if config::is_provider_dmx() {
        let model = config::get_dmx_model_name();
        dmx::create_chat_request(model, msgs, stop, response_format)
    } else if config::is_provider_openai() {
        let model = config::get_openai_model_name();
        openai::create_chat_request(model, msgs, stop, response_format)
    } else if config::is_provider_opencode() {
        let model = config::get_opencode_model().unwrap_or_else(|| "opencode-default".to_string());
        opencode::create_chat_request(model, msgs, stop, response_format)
    } else {
        let provider = config::get_llm_provider();
        Err(eyre::eyre!(
            "Unknown provider: {}. Supported: 'openai', 'dmx', 'opencode'",
            provider
        ))
    }
}

/// Create a chat request with a specific model name using the configured LLM provider
/// This function automatically delegates to the appropriate provider (OpenAI, DMX, or OpenCode)
/// based on the PROVIDER environment variable.
pub fn create_chat_request_with_model(
    model: String,
    msgs: Vec<ChatCompletionRequestMessage>,
    stop: Option<String>,
    response_format: Option<ResponseFormat>,
) -> Result<CreateChatCompletionRequest> {
    if config::is_provider_dmx() {
        dmx::create_chat_request(model, msgs, stop, response_format)
    } else if config::is_provider_openai() {
        openai::create_chat_request(model, msgs, stop, response_format)
    } else if config::is_provider_opencode() {
        opencode::create_chat_request(model, msgs, stop, response_format)
    } else {
        let provider = config::get_llm_provider();
        Err(eyre::eyre!(
            "Unknown provider: {}. Supported: 'openai', 'dmx', 'opencode'",
            provider
        ))
    }
}

/// Get a chat response using the configured LLM provider
/// This function automatically delegates to the appropriate provider (OpenAI, DMX, or OpenCode)
/// based on the PROVIDER environment variable.
pub async fn get_chat_response(
    request: CreateChatCompletionRequest,
) -> Result<CreateChatCompletionResponse> {
    if config::is_provider_dmx() {
        dmx::get_chat_response(request).await
    } else if config::is_provider_openai() {
        openai::get_chat_response(request).await
    } else if config::is_provider_opencode() {
        opencode::get_chat_response(request).await
    } else {
        let provider = config::get_llm_provider();
        Err(eyre::eyre!(
            "Unknown provider: {}. Supported: 'openai', 'dmx', 'opencode'",
            provider
        ))
    }
}

/// concat the prefix, text and suffix.
pub fn program_infill(prefix: &str, text: &str, suffix: &str) -> String {
    let mut new_program = prefix.to_owned();
    new_program.push_str(text);
    new_program.push_str(suffix);
    new_program
}

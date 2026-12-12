use crate::{config, request};
use async_openai::types::ChatCompletionRequestMessage;
use eyre::{ensure, Result, WrapErr};

pub(super) fn connect() -> Result<()> {
    let provider = config::get_llm_provider();
    let runtime = super::runtime()?;
    if config::is_provider_opencode() {
        runtime
            .block_on(request::opencode::check_opencode_connection())
            .wrap_err("OpenCode connection test")?;
        return Ok(());
    }
    let key = if config::is_provider_dmx() {
        "DMX_API_KEY"
    } else {
        "OPENAI_API_KEY"
    };
    ensure!(
        std::env::var(key).is_ok_and(|s| !s.trim().is_empty()),
        "missing {key}"
    );
    let messages = vec![
        ChatCompletionRequestMessage::System(
            "You are a helpful assistant. Please reply briefly."
                .to_string()
                .into(),
        ),
        ChatCompletionRequestMessage::User(
            format!("Please reply '{provider} connection test succeeded'").into(),
        ),
    ];
    let request = request::create_chat_request(messages, None, None)?;
    let reply = runtime
        .block_on(request::get_chat_response(request))
        .wrap_err_with(|| format!("{provider} connection test"))?;
    ensure!(
        reply
            .choices
            .first()
            .and_then(|c| c.message.content.as_deref())
            .is_some_and(|text| !text.trim().is_empty()),
        "{provider} returned an empty response"
    );
    log::info!("{provider} connection test succeeded");
    Ok(())
}

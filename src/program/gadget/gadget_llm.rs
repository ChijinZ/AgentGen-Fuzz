use crate::{config, Deopt};
use eyre::Result;
use log::error;
use serde::{Deserialize, Serialize};
use serde::de::Deserializer;
use super::FuncGadget;
use async_openai::types::{ChatCompletionRequestMessage, ResponseFormat};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LLMExtractedAPI {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub is_macro: bool,
    pub expanded_function_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub recommended_for_fuzzing: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub signature: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub parameters: Vec<LLMParameter>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub return_type: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LLMParameter {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub type_name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub description: String,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    let option = Option::<T>::deserialize(deserializer)?;
    Ok(option.unwrap_or_default())
}

pub fn extract_apis_with_llm(deopt: &Deopt) -> Result<Vec<FuncGadget>> {
    let headers = deopt.obtain_library_include_headers()?;
    let mut all_gadgets = Vec::new();
    
    for header in headers {
        if let Some(ext) = header.extension() {
            if ext != "h" && ext != "hpp" && ext != "hxx" {
                continue;
            }
        }
        
        let header_content = std::fs::read_to_string(&header)?;
        let extracted_apis = extract_apis_from_header_content(&header_content, &header.to_string_lossy())?;
        
        for api in extracted_apis {
            let gadget = convert_llm_api_to_gadget(api)?;
            if gadget.is_macro && gadget.arg_types.len() == 0 && gadget.ret_type.len() == 0 {
                // The LLM wrongly extracted this API, skip it
                continue;
            }
            if !gadget.recommended_for_fuzzing {
                // The LLM does not recommend this API, skip it
                continue;
            }
            all_gadgets.push(gadget);
        }
    }
    
    // Remove duplicates based on name
    let mut seen = std::collections::HashSet::new();
    all_gadgets.retain(|g| seen.insert(g.name.clone()));
    
    Ok(all_gadgets)
}

/// Split header content into syntax-aware units that end at safe boundaries,
/// then pack them into chunks under an approximate char budget.
fn chunk_header_content(header_content: &str, max_chars: usize) -> Vec<String> {
    fn is_unit_terminator(line: &str) -> bool {
        let trimmed = line.trim_end();
        // Safe boundaries typically end with ';' or '}' (e.g., '};').
        // Also treat '#endif' as a boundary.
        trimmed.ends_with(';') || trimmed.ends_with('}') || trimmed.starts_with("#endif")
    }

    // First split into units without breaking declarations/macros.
    let mut units: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut paren_depth: i32 = 0;   // '('
    let mut brace_depth: i32 = 0;   // '{'
    let mut in_block_comment = false;
    let mut macro_continuation = false; // lines ending with '\\'

    for raw_line in header_content.lines() {
        let mut line = raw_line.to_string();

        // Track block comments naively to avoid counting braces/parentheses inside them.
        // This is a best-effort heuristic, not a full C parser.
        let mut i = 0usize;
        while i + 1 < line.len() {
            let pair = &line[i..i + 2];
            if !in_block_comment && pair == "/*" {
                in_block_comment = true;
                i += 2;
                continue;
            }
            if in_block_comment && pair == "*/" {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
        }
        if in_block_comment {
            // While in block comment, just append and continue
            if !current.is_empty() { current.push('\n'); }
            current.push_str(&line);
            macro_continuation = line.trim_end().ends_with('\\');
            continue;
        }

        // Remove line comments to avoid counting delimiters inside them
        if let Some(pos) = line.find("//") {
            line.truncate(pos);
        }

        // Update simple parentheses/braces depth (ignore quotes for simplicity)
        for ch in line.chars() {
            match ch {
                '(' => paren_depth += 1,
                ')' => paren_depth -= 1,
                '{' => brace_depth += 1,
                '}' => brace_depth -= 1,
                _ => {}
            }
        }

        if !current.is_empty() { current.push('\n'); }
        current.push_str(&raw_line);

        // Decide if we can end a unit at this line
        let safe_level = paren_depth <= 0 && brace_depth <= 0 && !macro_continuation;
        if safe_level && is_unit_terminator(&line) {
            units.push(std::mem::take(&mut current));
        }

        macro_continuation = line.trim_end().ends_with('\\');
    }
    if !current.trim().is_empty() {
        units.push(current);
    }

    // Now pack units under the char budget.
    let mut chunks: Vec<String> = Vec::new();
    let mut acc = String::new();
    for unit in units {
        // If a single unit is too large, we need to split it
        if unit.len() > max_chars {
            // If we have accumulated content, push it first
            if !acc.is_empty() {
                chunks.push(std::mem::take(&mut acc));
            }
            
            // Split the large unit into smaller pieces
            let mut remaining = &unit[..];
            while !remaining.is_empty() {
                let split_point = if remaining.len() > max_chars {
                    // Try to find a good split point (newline or space)
                    let search_range = remaining.len().min(max_chars);
                    let search_slice = &remaining[..search_range];
                    
                    // Prefer splitting at newline
                    if let Some(pos) = search_slice.rfind('\n') {
                        pos + 1
                    } else if let Some(pos) = search_slice.rfind(' ') {
                        pos + 1
                    } else {
                        // If no good split point, just split at max_chars
                        max_chars
                    }
                } else {
                    remaining.len()
                };
                
                let (chunk, rest) = remaining.split_at(split_point);
                chunks.push(chunk.to_string());
                remaining = rest;
            }
        } else if acc.is_empty() {
            acc = unit;
        } else if acc.len() + unit.len() + 1 <= max_chars {
            acc.push_str("\n");
            acc.push_str(&unit);
        } else {
            chunks.push(std::mem::take(&mut acc));
            acc = unit;
        }
    }
    if !acc.is_empty() {
        chunks.push(acc);
    }

    chunks
}

fn extract_apis_from_header_content(header_content: &str, header_path: &str) -> Result<Vec<LLMExtractedAPI>> {
    let project_name = config::get_library_name();

    // // Determine approximate character budget
    // let char_budget: usize = if let Some(limit) = config::get_openai_context_limit().clone() {
    //     // Rough conversion: ~4 chars per token
    //     (limit as usize).saturating_mul(4).max(2000)
    // } else {
    //     12000
    // };
    // // Keep some headroom for prompt wrappers
    // let max_chars = char_budget.saturating_sub(1500).max(2000);
    let max_chars = 3000;

    let chunks = chunk_header_content(header_content, max_chars);

    let mut all_apis: Vec<LLMExtractedAPI> = Vec::new();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| panic!("Unable to build the openai runtime."));

    for (idx, chunk) in chunks.iter().enumerate() {
        let system_prompt = format!(
            r#"You are an expert C/C++ API analyzer specializing in extracting fuzzable APIs from header files.
Your task is to analyze header file content and extract all function declarations and macro definitions that could be used for fuzzing.

For each API, you need to determine:
1. Whether it\'s a function or a macro
2. If it\'s a macro, what function it expands to
3. Whether it\'s recommended for fuzzing (avoid internal/private APIs, prefer public interfaces)
4. Complete function signature with parameter types and names
5. Complete function return type(s)

Guidelines for fuzzing recommendations:
- RECOMMEND: Public API functions, convenience macros that call public functions
- AVOID: Anything other than function-like APIs, such as constant, variable declarations, class definitions, etc.
- AVOID: Internal functions (often with _ver, _internal, _private suffixes), deprecated functions,
  functions marked as "should not be called directly", functions requiring specific ABI versions

Project: {project_name}
Header file: {header_path}
This is chunk {idx} of the header file. Only extract APIs that are fully present in this chunk; do not infer from context outside this chunk.

RESPONSE FORMAT REQUIREMENT:
- You MUST respond with a single valid JSON object only.
- Do not include any text before or after the JSON object.
"#
        );

        let user_prompt = format!(
            r#"Please extract all fuzzable APIs from this header file content chunk:

```c
{chunk}
```

Return your analysis as a JSON OBJECT with the following structure:
{{
  "apis": [
    {{
      "name": "function_or_macro_name",
      "is_macro": true/false,
      "expanded_function_name": "actual_function_name_if_macro" or null,
      "recommended_for_fuzzing": true/false,
      "signature": "complete_function_signature",
      "parameters": [
        {{
          "name": "param_name",
          "type_name": "param_type",
          "description": "brief_description"
        }}
      ],
      "return_type": "return_type",
      "description": "brief_description_of_what_the_api_does"
    }}
  ]
}}

Focus on:
1. Public API functions that users would typically call
2. Convenience macros that expand to public functions
3. Functions that take data as input (good for fuzzing)
4. Avoid internal implementation details and version-specific functions
5. **Avoid Things other than function-like APIs**, such as constant, variable declarations, class definitions, etc.

Be thorough but selective - only include APIs that would be useful for fuzzing.

The API signature should be complete and correct, including **ALL parameters and ALL return type**. Otherwise, it's not a valid API and I cannot use it for fuzzing.

two concrete examples for judging whether a macro is recommended for fuzzing:
```c
#define PREMUL_SH(m)           ((m) << 23)  // This is a macro; the parameter type of m should be int; recommended_for_fuzzing should be false because it's too simple

#define vpx_codec_dec_init(ctx, iface, cfg, flags) \
  vpx_codec_dec_init_ver(ctx, iface, cfg, flags, VPX_DECODER_ABI_VERSION) // This is a macro; the parameters' types should look at the function it expands to; recommended_for_fuzzing should be true because the function it expands to is worth fuzzing
```

Strict formatting rules:
- Do not output null for any string fields; use empty string "" if unknown.
- Do not output null for arrays; use [] if empty.
- Only "expanded_function_name" may be null when not a macro."#
        );

        let system_msg = ChatCompletionRequestMessage::System(system_prompt.into());
        let user_msg = ChatCompletionRequestMessage::User(user_prompt.into());

        let req = crate::request::openai::create_chat_request(config::get_openai_model_name(), vec![system_msg, user_msg], None, Some(ResponseFormat::JsonObject))
            .map_err(|e| eyre::eyre!("Failed to create chat request: {}", e))?;

        let llm_result = rt
            .block_on(crate::request::openai::get_chat_response(req))
            .map_err(|e| eyre::eyre!("Failed to get chat response: {}", e))?;

        let response = llm_result.choices[0].message.content.clone().unwrap_or_default();

        // Try to extract a JSON object, then read "apis" field
        if let (Some(start), Some(end)) = (response.find('{'), response.rfind('}')) {
            let json_obj = &response[start..=end];
            #[derive(Deserialize)]
            struct ApiObject { apis: Vec<LLMExtractedAPI> }
            match serde_json::from_str::<ApiObject>(json_obj) {
                Ok(mut obj) => {
                    all_apis.append(&mut obj.apis);
                }
                Err(e) => {
                    // Fallback: try parse as array for robustness
                    match serde_json::from_str::<Vec<LLMExtractedAPI>>(json_obj) {
                        Ok(mut apis) => { all_apis.append(&mut apis); }
                        Err(_) => {
                            error!("Failed to parse LLM response for chunk {} as JSON object: {}", idx, e);
                        }
                    }
                }
            }
        } else {
            error!("No valid JSON object found in LLM response for chunk {}", idx);
        }
    }

    Ok(all_apis)
}

fn convert_llm_api_to_gadget(api: LLMExtractedAPI) -> Result<FuncGadget> {
    let mut arg_idents = Vec::new();
    let mut arg_types = Vec::new();
    let mut alias_arg_types = Vec::new();

    for param in api.parameters {
        arg_idents.push(param.name);
        arg_types.push(param.type_name.clone());
        alias_arg_types.push(param.type_name);
    }

    Ok(FuncGadget {
        name: api.name,
        arg_idents,
        arg_types,
        alias_arg_types,
        ret_type: api.return_type.clone(),
        alias_ret_type: api.return_type,
        is_macro: api.is_macro,
        expanded_function_name: api.expanded_function_name,
        recommended_for_fuzzing: api.recommended_for_fuzzing,
    })
}

use crate::{config, Deopt};
use eyre::Result;
use log::{error, info};
use serde::{Deserialize, Serialize};
use super::FuncGadget;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LLMExtractedAPI {
    pub name: String,
    pub is_macro: bool,
    pub expanded_function_name: Option<String>,
    pub recommended_for_fuzzing: bool,
    pub signature: String,
    pub parameters: Vec<LLMParameter>,
    pub return_type: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LLMParameter {
    pub name: String,
    pub type_name: String,
    pub description: String,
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
            all_gadgets.push(gadget);
        }
    }
    
    // Remove duplicates based on name
    let mut seen = std::collections::HashSet::new();
    all_gadgets.retain(|g| seen.insert(g.name.clone()));
    
    Ok(all_gadgets)
}

fn extract_apis_from_header_content(header_content: &str, header_path: &str) -> Result<Vec<LLMExtractedAPI>> {
    let project_name = config::get_library_name();
    
    let system_prompt = format!(
        r#"You are an expert C/C++ API analyzer specializing in extracting fuzzable APIs from header files. 
Your task is to analyze header file content and extract all function declarations and macro definitions that could be used for fuzzing.

For each API, you need to determine:
1. Whether it's a function or a macro
2. If it's a macro, what function it expands to
3. Whether it's recommended for fuzzing (avoid internal/private APIs, prefer public interfaces)
4. Complete function signature with parameter types and names
5. Return type

Guidelines for fuzzing recommendations:
- RECOMMEND: Public API functions, convenience macros that call public functions
- AVOID: Internal functions (often with _ver, _internal, _private suffixes), deprecated functions, 
  functions marked as "should not be called directly", functions requiring specific ABI versions

Project: {project_name}
Header file: {header_path}

Analyze the following header content and extract all relevant APIs:"#
    );

    let user_prompt = format!(
        r#"Please extract all fuzzable APIs from this header file content:

```c
{header_content}
```

Return your analysis as a JSON array of API objects with the following structure:
```json
[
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
```

Focus on:
1. Public API functions that users would typically call
2. Convenience macros that expand to public functions
3. Functions that take data as input (good for fuzzing)
4. Avoid internal implementation details and version-specific functions

Be thorough but selective - only include APIs that would be useful for fuzzing."#
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| panic!("Unable to build the openai runtime."));

    let system_msg = async_openai::types::ChatCompletionRequestMessageArgs::default()
        .role(async_openai::types::Role::System)
        .content(system_prompt)
        .build()
        .unwrap();

    let user_msg = async_openai::types::ChatCompletionRequestMessageArgs::default()
        .role(async_openai::types::Role::User)
        .content(user_prompt)
        .build()
        .unwrap();

    let req = crate::request::openai::create_chat_request(vec![system_msg, user_msg], None)
        .map_err(|e| eyre::eyre!("Failed to create chat request: {}", e))?;

    let llm_result = rt
        .block_on(crate::request::openai::get_chat_response(req))
        .map_err(|e| eyre::eyre!("Failed to get chat response: {}", e))?;

    let response = &llm_result.choices[0].message.content;
    
    // Try to extract JSON from the response
    let json_start = response.find('[');
    let json_end = response.rfind(']');
    
    let json_content = if let (Some(start), Some(end)) = (json_start, json_end) {
        &response[start..=end]
    } else {
        return Err(eyre::eyre!("No valid JSON array found in LLM response"));
    };

    let apis: Vec<LLMExtractedAPI> = serde_json::from_str(json_content)
        .map_err(|e| eyre::eyre!("Failed to parse LLM response as JSON: {}", e))?;

    Ok(apis)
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

# LLM-based API Extraction

This document describes the enhanced API extraction functionality that uses LLM to extract fuzzable APIs from header files, including macros that traditional AST parsing cannot handle.

## Overview

The enhanced `get_func_gadgets()` function now combines traditional AST parsing with LLM-based extraction to provide comprehensive API coverage. This hybrid approach addresses the limitations of traditional AST parsing:

1. **Cannot handle macros**: Function-like macros are not captured by AST parsing
2. **No API filtering**: All functions are included regardless of whether they're suitable for fuzzing
3. **No semantic understanding**: Cannot distinguish between public APIs and internal implementation details

The enhanced extraction addresses these limitations by:
- Using traditional AST parsing for reliable function extraction
- Using LLM analysis to capture macros and provide semantic understanding
- Merging both results with intelligent deduplication

## Enhanced FuncGadget Structure

The `FuncGadget` struct has been enhanced with three new fields:

```rust
pub struct FuncGadget {
    // ... existing fields ...
    
    /// Whether this API is a macro
    pub is_macro: bool,
    
    /// The actual function name after macro expansion (if it's a macro)
    pub expanded_function_name: Option<String>,
    
    /// Whether this API is recommended for fuzz driver testing
    pub recommended_for_fuzzing: bool,
}
```

### New Fields Explained

- **`is_macro`**: Indicates whether the API is a macro definition rather than a function
- **`expanded_function_name`**: For macros, shows the actual function they expand to (e.g., `vpx_codec_dec_init` expands to `vpx_codec_dec_init_ver`)
- **`recommended_for_fuzzing`**: Indicates whether this API is suitable for fuzzing (avoids internal/private APIs)

## Usage

### Basic Usage

```rust
use prompt_fuzz::program::gadget::{
    get_func_gadgets,           // Enhanced extraction (combines AST + LLM)
    get_func_gadgets_enhanced,  // Same as get_func_gadgets() (enhanced method)
    get_recommended_func_gadgets, // Only recommended APIs
    get_macro_func_gadgets,     // Only macro APIs
};

// Get all APIs (enhanced method - combines traditional AST parsing and LLM extraction)
let all_apis = get_func_gadgets();

// Same as above (enhanced method)
let enhanced_apis = get_func_gadgets_enhanced();

// Get only recommended APIs for fuzzing
let recommended_apis = get_recommended_func_gadgets();

// Get only macro APIs
let macro_apis = get_macro_func_gadgets();
```

### Working with Enhanced Gadgets

```rust
for gadget in get_func_gadgets_enhanced() {
    println!("API: {}", gadget.name);
    println!("  Signature: {}", gadget.gen_signature());
    println!("  Is macro: {}", gadget.is_macro());
    println!("  Recommended for fuzzing: {}", gadget.is_recommended_for_fuzzing());
    
    if let Some(expanded) = gadget.get_expanded_function_name() {
        println!("  Expands to: {}", expanded);
    }
}
```

## Example: VPX Codec Library

For the VPX codec library example mentioned in the requirements:

```c
// Internal function (not recommended for fuzzing)
vpx_codec_err_t vpx_codec_dec_init_ver(vpx_codec_ctx_t *ctx,
                                       vpx_codec_iface_t *iface,
                                       const vpx_codec_dec_cfg_t *cfg,
                                       vpx_codec_flags_t flags, int ver);

// Convenience macro (recommended for fuzzing)
#define vpx_codec_dec_init(ctx, iface, cfg, flags) \
  vpx_codec_dec_init_ver(ctx, iface, cfg, flags, VPX_DECODER_ABI_VERSION)
```

The LLM extraction would identify:
- `vpx_codec_dec_init_ver`: `is_macro = false`, `recommended_for_fuzzing = false`
- `vpx_codec_dec_init`: `is_macro = true`, `expanded_function_name = Some("vpx_codec_dec_init_ver")`, `recommended_for_fuzzing = true`

## LLM Prompt Design

The system uses carefully crafted prompts to ensure high-quality extraction:

### System Prompt
- Defines the role as an expert C/C++ API analyzer
- Provides guidelines for fuzzing recommendations
- Explains what to avoid (internal functions, deprecated APIs, etc.)

### User Prompt
- Requests structured JSON output
- Specifies focus areas (public APIs, convenience macros, data input functions)
- Emphasizes selectivity for fuzzing usefulness

## Benefits

1. **Macro Support**: Captures function-like macros that traditional parsing misses
2. **Semantic Filtering**: Distinguishes between public APIs and internal implementation details
3. **Better Coverage**: Finds more fuzzable APIs by understanding macro expansions
4. **Quality Control**: Only includes APIs that are actually useful for fuzzing

## Performance Considerations

- Enhanced extraction combines both traditional AST parsing and LLM analysis
- Traditional AST parsing provides fast, reliable function extraction
- LLM analysis adds macro support and semantic filtering
- Results are cached using `OnceCell` for subsequent calls
- The hybrid approach provides the best of both worlds: speed and comprehensiveness

## Error Handling

The LLM extraction gracefully handles errors:
- If LLM extraction fails, returns an empty vector
- Logs errors for debugging
- Falls back to traditional extraction if needed

## Future Enhancements

Potential improvements:
1. **Batch Processing**: Process multiple headers in a single LLM call
2. **Caching**: Cache LLM responses to avoid repeated API calls
3. **Hybrid Approach**: Combine AST parsing with LLM analysis for better performance
4. **Custom Prompts**: Allow project-specific prompt customization

use prompt_fuzz::program::gadget::{
    get_func_gadgets_enhanced, get_macro_func_gadgets, get_recommended_func_gadgets,
};

fn main() {
    println!("=== LLM-based API Extraction Example ===\n");

    // Get enhanced function gadgets (combines traditional AST parsing and LLM extraction)
    println!("1. Enhanced API extraction (AST + LLM):");
    let enhanced_gadgets = get_func_gadgets_enhanced();
    println!("   Found {} APIs", enhanced_gadgets.len());
    
    // Show examples with new fields
    for (i, gadget) in enhanced_gadgets.iter().take(5).enumerate() {
        println!("   {}. {} -> {}", i + 1, gadget.name, gadget.gen_signature());
        println!("      Macro: {}, Recommended: {}", 
                 gadget.is_macro(), 
                 gadget.is_recommended_for_fuzzing());
        if let Some(expanded) = gadget.get_expanded_function_name() {
            println!("      Expands to: {}", expanded);
        }
    }
    println!();

    // Get only recommended gadgets for fuzzing
    println!("3. Recommended APIs for fuzzing:");
    let recommended_gadgets = get_recommended_func_gadgets();
    println!("   Found {} recommended APIs", recommended_gadgets.len());
    
    for (i, gadget) in recommended_gadgets.iter().take(5).enumerate() {
        println!("   {}. {} -> {}", i + 1, gadget.name, gadget.gen_signature());
    }
    println!();

    // Get macro gadgets
    println!("4. Macro APIs:");
    let macro_gadgets = get_macro_func_gadgets();
    println!("   Found {} macro APIs", macro_gadgets.len());
    
    for (i, gadget) in macro_gadgets.iter().take(5).enumerate() {
        println!("   {}. {} -> {}", i + 1, gadget.name, gadget.gen_signature());
        if let Some(expanded) = gadget.get_expanded_function_name() {
            println!("      Expands to: {}", expanded);
        }
    }
    println!();

    // Summary
    println!("5. Summary:");
    println!("   Enhanced extraction: {} APIs", enhanced_gadgets.len());
    println!("   Recommended for fuzzing: {} APIs", recommended_gadgets.len());
    println!("   Macro APIs: {} APIs", macro_gadgets.len());
    
    let recommended_count = recommended_gadgets.len();
    let macro_count = macro_gadgets.len();
    println!("   APIs suitable for fuzzing: {} APIs", recommended_count);
    println!("   Macro APIs that expand to functions: {} APIs", macro_count);
}

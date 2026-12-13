def count_keywords_in_file(file_path, target_strings):
    """
    Count occurrences of target strings in a text file and return total count.
    
    Args:
        file_path (str): Path to the text file
        target_strings (list): List of strings to search for
    
    Returns:
        int: Total count of all target string occurrences
    """
    total_count = 0
    
    try:
        with open(file_path, 'r', encoding='utf-8') as file:
            content = file.read()
            
            for target_str in target_strings:
                count = content.count(target_str)
                total_count += count
                print(f"'{target_str}': {count} occurrences")
                
        print(f"Total count: {total_count}")
        return total_count
        
    except FileNotFoundError:
        print(f"File not found: {file_path}")
        return 0
    except Exception as e:
        print(f"Error reading file: {e}")
        return 0

# Your existing target strings
target_strs = ["per-api driver request",
               "generating driver request:",
               "]request:",
               "]api selection request"]

# Example usage:
if __name__ == "__main__":
    # Count keywords in a specific file
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Count request markers in an existing log.")
    parser.add_argument("log", type=Path, help="Path to the log file")
    args = parser.parse_args()
    if not args.log.is_file():
        parser.error(f"log file does not exist: {args.log}")
    total = count_keywords_in_file(args.log, target_strs)
    print(f"Total occurrences: {total}")

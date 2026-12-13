#!/usr/bin/env python3
"""
Log Analyzer for LLM Response Times

This script analyzes log files to extract LLM response times and calculate statistics.
It supports both individual log files and directories containing log files.

Usage:
    python analyze_llm_times.py file1.log file2.log
    python analyze_llm_times.py /path/to/log/directory
    python analyze_llm_times.py file1.log /path/to/directory file2.log
"""

import os
import re
import sys
import argparse
from pathlib import Path
from typing import List, Tuple


def extract_llm_times_from_file(filepath: str) -> List[int]:
    """
    Extract all LLM response times from a single log file.
    
    Args:
        filepath: Path to the log file
        
    Returns:
        List of response times in seconds
    """
    times = []
    pattern = re.compile(r'LLM response time: (\d+)s')
    
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                match = pattern.search(line)
                if match:
                    times.append(int(match.group(1)))
    except Exception as e:
        print(f"Warning: Could not read file {filepath}: {e}", file=sys.stderr)
    
    return times


def find_log_files(path: str) -> List[str]:
    """
    Find all .log files in a directory (recursively).
    
    Args:
        path: Directory path to search
        
    Returns:
        List of log file paths
    """
    log_files = []
    path_obj = Path(path)
    
    if path_obj.is_file():
        if path_obj.suffix == '.log':
            log_files.append(str(path_obj))
    elif path_obj.is_dir():
        # Find all .log files recursively
        for log_file in path_obj.rglob('*.log'):
            if log_file.is_file():
                log_files.append(str(log_file))
    
    return log_files


def collect_all_times(inputs: List[str]) -> Tuple[List[int], dict]:
    """
    Collect LLM response times from all input paths.
    
    Args:
        inputs: List of file paths or directory paths
        
    Returns:
        Tuple of (all_times, file_stats) where file_stats is a dict mapping
        filenames to their individual time lists
    """
    all_times = []
    file_stats = {}
    
    for input_path in inputs:
        log_files = find_log_files(input_path)
        
        if not log_files:
            print(f"Warning: No log files found in {input_path}", file=sys.stderr)
            continue
        
        for log_file in log_files:
            times = extract_llm_times_from_file(log_file)
            if times:
                all_times.extend(times)
                file_stats[log_file] = times
                print(f"Found {len(times)} LLM response time(s) in: {log_file}")
    
    return all_times, file_stats


def calculate_statistics(times: List[int]) -> dict:
    """
    Calculate statistics for the collected times.
    
    Args:
        times: List of response times in seconds
        
    Returns:
        Dictionary containing statistical measures
    """
    if not times:
        return {}
    
    return {
        'count': len(times),
        'average': sum(times) / len(times),
        'min': min(times),
        'max': max(times),
        'total': sum(times)
    }


def main():
    parser = argparse.ArgumentParser(
        description='Analyze log files to extract and calculate LLM response times.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s file1.log file2.log
  %(prog)s /path/to/log/directory
  %(prog)s file1.log /path/to/directory file2.log
        """
    )
    parser.add_argument(
        'inputs',
        nargs='+',
        help='Log files or directories containing log files'
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Show detailed statistics per file'
    )
    
    args = parser.parse_args()
    
    # Collect all times
    all_times, file_stats = collect_all_times(args.inputs)
    
    if not all_times:
        print("\nNo LLM response times found in the provided files/directories.")
        return 1
    
    print("\n" + "="*70)
    
    # Show per-file statistics if verbose
    if args.verbose:
        print("\nPer-File Statistics:")
        print("-"*70)
        for filepath, times in file_stats.items():
            stats = calculate_statistics(times)
            print(f"\n{filepath}")
            print(f"  Count: {stats['count']}")
            print(f"  Average: {stats['average']:.2f}s")
            print(f"  Min: {stats['min']}s")
            print(f"  Max: {stats['max']}s")
            print(f"  Total: {stats['total']}s")
    
    # Show overall statistics
    overall_stats = calculate_statistics(all_times)
    print("\nOverall Statistics:")
    print("-"*70)
    print(f"Total LLM Response Times Found: {overall_stats['count']}")
    print(f"Average LLM Response Time: {overall_stats['average']:.2f}s")
    print(f"Minimum LLM Response Time: {overall_stats['min']}s")
    print(f"Maximum LLM Response Time: {overall_stats['max']}s")
    print(f"Total Time Spent: {overall_stats['total']}s ({overall_stats['total']/60:.2f} minutes)")
    print("="*70)
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
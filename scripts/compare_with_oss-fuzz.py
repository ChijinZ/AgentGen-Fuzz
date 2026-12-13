#!/usr/bin/env python3
"""
OSS-Fuzz Comparison Script

Compare our fuzzing coverage results with OSS-Fuzz continuous fuzzing using fuzzintrospector API
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, List, Any, Tuple
from datetime import datetime
from collections import defaultdict
import re

# OSS-Fuzz API endpoint
FUZZINTROSPECTOR_API = "https://introspector.oss-fuzz.com/api"


class DataLoader:
    """Load coverage data from our results"""
    
    def __init__(self, final_output_dir: Path):
        self.final_output_dir = final_output_dir
        
    def discover_projects(self) -> List[str]:
        """Discover all projects in final_output directory"""
        projects = []
        for item in self.final_output_dir.iterdir():
            if item.is_dir() and not item.name.endswith("ExpResult"):
                projects.append(item.name)
        return sorted(projects)
    
    def load_branches_data(self, project: str) -> Dict[str, Any]:
        """Load branches.json for a project"""
        branches_file = self.final_output_dir / project / "misc" / "branches.json"
        if not branches_file.exists():
            return {}
        
        try:
            with open(branches_file, 'r') as f:
                data = json.load(f)
            return data.get('branches', {})
        except Exception as e:
            print(f"  Error loading branches.json for {project}: {e}")
            return {}
    
    def analyze_branches(self, branches_data: Dict[str, Any]) -> Dict[str, int]:
        """Analyze branch coverage statistics"""
        total_branches = 0
        covered_branches = 0
        
        for function_name, function_data in branches_data.items():
            branches = function_data.get('branches', [])
            for branch in branches:
                total_branches += 1
                bucket = branch.get('bucket', 4294967295)
                # bucket == 4294967295 means uncovered
                if bucket != 4294967295:
                    covered_branches += 1
        
        return {
            'total_branches': total_branches,
            'covered_branches': covered_branches,
            'coverage_rate': (covered_branches / total_branches * 100) if total_branches > 0 else 0
        }
    
    def load_project_data(self, project: str) -> Dict[str, Any]:
        """Load coverage data for a single project"""
        branches_data = self.load_branches_data(project)
        branch_stats = self.analyze_branches(branches_data)
        
        return {
            'project': project,
            'total_branches': branch_stats['total_branches'],
            'covered_branches': branch_stats['covered_branches'],
            'coverage_rate': branch_stats['coverage_rate']
        }


class OSSFuzzComparator:
    """Compare with OSS-Fuzz using fuzzintrospector API"""
    
    # Mapping from our project names to OSS-Fuzz project IDs
    PROJECT_NAME_MAPPING = {
        'cJSON': 'cjson',
        'cre2': 're2',
        'libmagic': 'file',
        # Add more mappings as needed
    }
    
    def __init__(self, api_base: str, final_output_dir_name: str, results_dir: Path):
        import requests

        self.api_base = api_base
        self.final_output_dir_name = final_output_dir_name
        self.results_dir = results_dir
        self.comparison_results = []
        self._session = requests.Session()
        self._fn_export_dir = self.results_dir / "oss_fuzz_function_lists"
        self._fn_export_dir.mkdir(parents=True, exist_ok=True)
    
    def map_project_name(self, project: str) -> str:
        """Map our project name to OSS-Fuzz project ID"""
        mapped = self.PROJECT_NAME_MAPPING.get(project, project)
        if mapped != project:
            print(f"  Mapping project name: {project} -> {mapped}")
        return mapped
        
    def get_project_info(self, project: str) -> Dict[str, Any]:
        """Get detailed information about a project from OSS-Fuzz"""
        try:
            # Try different project name formats
            # OSS-Fuzz often uses lowercase names
            project_variants = [project, project.lower(), project.upper()]
            
            for variant in project_variants:
                try:
                    url = f"{self.api_base}/project-summary?project={variant}"
                    print(f"  Trying URL: {url}")
                    response = self._session.get(url, timeout=30)
                    
                    if response.status_code == 200:
                        data = response.json()
                        print(f"  Successfully fetched data for {variant}")
                        return data
                except Exception as e:
                    continue
            
            print(f"  Could not fetch data for {project} (tried: {project_variants})")
            return {}
        except Exception as e:
            print(f"  Error fetching project info for {project}: {e}")
            return {}

    def _parse_llvm_cov_report_html(self, html: str) -> Dict[str, Any]:
        """
        Parse OSS-Fuzz LLVM coverage HTML report (report.html) and extract covered/total counts.

        We read the Totals row in the top-level table and parse cells like:
          49.89% (438/878)

        Returns line/function/region metrics when present.
        """
        out = {
            "has_data": False,
            "line_percent": None,
            "line_covered": None,
            "line_total": None,
            "function_percent": None,
            "function_covered": None,
            "function_total": None,
            "region_percent": None,
            "region_covered": None,
            "region_total": None,
        }
        if not html:
            return out

        # Totals row is typically in <tfoot> and contains "<pre>Totals</pre>".
        m = re.search(r"<pre>\s*Totals\s*</pre>([\s\S]*?)</tr>", html, re.IGNORECASE)
        if not m:
            return out

        row_html = m.group(1)
        triples = re.findall(r"([0-9]+(?:\.[0-9]+)?)%\s*\((\d+)\s*/\s*(\d+)\)", row_html)
        # Expected order: line, function, region
        if len(triples) < 2:
            return out

        def _conv(t):
            pct, cov, tot = t
            return float(pct), int(cov), int(tot)

        try:
            line_pct, line_cov, line_tot = _conv(triples[0])
            fn_pct, fn_cov, fn_tot = _conv(triples[1])
            reg_pct = reg_cov = reg_tot = None
            if len(triples) >= 3:
                reg_pct, reg_cov, reg_tot = _conv(triples[2])

            out.update(
                {
                    "has_data": True,
                    "line_percent": line_pct,
                    "line_covered": line_cov,
                    "line_total": line_tot,
                    "function_percent": fn_pct,
                    "function_covered": fn_cov,
                    "function_total": fn_tot,
                    "region_percent": reg_pct,
                    "region_covered": reg_cov,
                    "region_total": reg_tot,
                }
            )
            return out
        except Exception:
            return out

    def get_llvm_cov_report_metrics(self, coverage_url: str) -> Dict[str, Any]:
        """
        Fetch + parse the OSS-Fuzz LLVM coverage report.html.

        This is the *same* data the OSS-Fuzz coverage UI shows (e.g. function coverage 438/878).
        """
        if not coverage_url:
            return {"has_data": False}
        try:
            resp = self._session.get(coverage_url, timeout=30)
            if resp.status_code != 200:
                return {"has_data": False}
            return self._parse_llvm_cov_report_html(resp.text)
        except Exception:
            return {"has_data": False}

    def get_all_functions(self, project: str) -> List[Dict[str, Any]]:
        """
        Fetch all-functions table for a project from fuzzintrospector.

        Endpoint:
          GET /api/all-functions?project=<PROJECT_NAME>

        Returns:
          List[dict] of function entries (empty list on failure).
        """
        try:
            project_variants = [project, project.lower(), project.upper()]
            for variant in project_variants:
                url = f"{self.api_base}/all-functions?project={variant}"
                print(f"  Trying function URL: {url}")
                resp = self._session.get(url, timeout=30)
                if resp.status_code != 200:
                    continue
                payload = resp.json()
                if isinstance(payload, dict) and payload.get("result") == "error":
                    continue
                if isinstance(payload, dict) and isinstance(payload.get("functions"), list):
                    print(f"  Successfully fetched functions for {variant} ({len(payload['functions'])} entries)")
                    return payload["functions"]
                # Fallback if API shape changes.
                if isinstance(payload, list):
                    print(f"  Successfully fetched functions for {variant} ({len(payload)} entries)")
                    return payload
            print(f"  Could not fetch functions for {project} (tried: {project_variants})")
            return []
        except Exception as e:
            print(f"  Error fetching functions for {project}: {e}")
            return []

    def _summarize_function_coverage(self, functions: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Summarize function coverage from /api/all-functions results.

        We treat a function as 'covered' if runtime coverage signal is non-zero.
        Current (observed) field on fuzzintrospector is: runtime_coverage_percent.
        We also support common fallbacks (runtime_hitcount, hitcount).
        """
        covered = []
        uncovered = []

        def _get_name(entry: Dict[str, Any]) -> str:
            return (
                entry.get("function_name")
                or entry.get("raw_function_name")
                or entry.get("name")
                or "UNKNOWN_FUNCTION"
            )

        def _get_file(entry: Dict[str, Any]) -> str:
            return entry.get("function_filename") or entry.get("file_path") or entry.get("filename") or ""

        def _get_runtime_signal(entry: Dict[str, Any]) -> float:
            for key in ("runtime_coverage_percent", "runtime_hitcount", "hitcount", "runtime_hits"):
                val = entry.get(key)
                if isinstance(val, (int, float)):
                    return float(val)
            return 0.0

        for fn in functions or []:
            if not isinstance(fn, dict):
                continue
            name = _get_name(fn)
            file_path = _get_file(fn)
            runtime_signal = _get_runtime_signal(fn)
            is_covered = runtime_signal > 0

            row = {
                "function_name": name,
                "function_filename": file_path,
                "runtime_signal": runtime_signal,
                "runtime_coverage_percent": fn.get("runtime_coverage_percent"),
                "is_reached": fn.get("is_reached"),
                "reached_by_fuzzers": fn.get("reached_by_fuzzers"),
                "accummulated_complexity": fn.get("accummulated_complexity"),
                "status": "covered" if is_covered else "uncovered",
            }
            if is_covered:
                covered.append(row)
            else:
                uncovered.append(row)

        total = len(covered) + len(uncovered)
        return {
            "has_data": total > 0,
            "total_functions": total,
            "covered_functions": len(covered),
            "uncovered_functions": len(uncovered),
            "function_coverage_rate": (len(covered) / total * 100) if total > 0 else 0.0,
            "functions": covered + uncovered,
            "covered_list": covered,
            "uncovered_list": uncovered,
        }

    def _summarize_function_coverage_from_rows(self, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Summarize coverage from already-normalized rows (each row has 'status')."""
        if not rows:
            return {
                "has_data": False,
                "total_functions": 0,
                "covered_functions": 0,
                "uncovered_functions": 0,
                "function_coverage_rate": 0.0,
            }
        total = len(rows)
        covered = sum(1 for r in rows if r.get("status") == "covered")
        return {
            "has_data": True,
            "total_functions": total,
            "covered_functions": covered,
            "uncovered_functions": total - covered,
            "function_coverage_rate": (covered / total * 100) if total > 0 else 0.0,
        }

    def _filter_rows_by_filename_prefix(self, rows: List[Dict[str, Any]], prefix: str) -> List[Dict[str, Any]]:
        """Keep rows where function_filename starts with prefix."""
        if not prefix:
            return rows or []
        out = []
        for r in rows or []:
            fn = r.get("function_filename")
            if isinstance(fn, str) and fn.startswith(prefix):
                out.append(r)
        return out

    def _safe_filename_part(self, s: str) -> str:
        """Make a string safe to use in filenames."""
        import re
        s = (s or "").strip()
        if not s:
            return "unknown"
        # Replace path separators and other problematic characters.
        s = s.replace(os.sep, "_").replace("/", "_")
        s = re.sub(r"[^A-Za-z0-9._-]+", "_", s)
        return s[:200]

    def export_function_lists_json(
        self,
        project: str,
        oss_fuzz_project: str,
        fn_cov: Dict[str, Any],
        oss_coverage: Dict[str, Any],
        scoped_summaries: Dict[str, Any] = None,
    ) -> str:
        """
        Export covered/uncovered function lists to a JSON file.

        Output path:
          experiment_results/oss_fuzz_function_lists/<project>__<oss_project>_functions.json
        """
        if not fn_cov or not fn_cov.get("has_data"):
            return ""

        out_name = (
            f"{self._safe_filename_part(project)}__{self._safe_filename_part(oss_fuzz_project)}_functions.json"
        )
        out_path = self._fn_export_dir / out_name

        payload = {
            "project": project,
            "oss_fuzz_project": oss_fuzz_project,
            "exported_at": datetime.now().isoformat(),
            "oss_fuzz_last_updated": oss_coverage.get("last_updated", "N/A") if oss_coverage else "N/A",
            "summary": {
                "total_functions": fn_cov.get("total_functions"),
                "covered_functions": fn_cov.get("covered_functions"),
                "uncovered_functions": fn_cov.get("uncovered_functions"),
                "function_coverage_rate": fn_cov.get("function_coverage_rate"),
            },
            "scoped_summaries": scoped_summaries or {},
            # Unified list where every function has an explicit "status": "covered" | "uncovered"
            "functions": fn_cov.get("functions", []),
            # Convenience split lists
            "covered_functions": fn_cov.get("covered_list", []),
            "uncovered_functions": fn_cov.get("uncovered_list", []),
        }

        with open(out_path, "w") as f:
            json.dump(payload, f, indent=2)
        return str(out_path)
    
    def fetch_and_compare(self, project: str, our_data: Dict[str, Any]) -> Dict[str, Any]:
        """Fetch OSS-Fuzz data and compare with our results"""
        print(f"\nProcessing project: {project}")
        
        # Map project name to OSS-Fuzz project ID
        oss_fuzz_project = self.map_project_name(project)
        
        # Fetch OSS-Fuzz data
        print(f"  Fetching OSS-Fuzz data for: {oss_fuzz_project}")
        project_info = self.get_project_info(oss_fuzz_project)
        
        # Parse OSS-Fuzz coverage
        oss_coverage = self._parse_oss_fuzz_coverage(project_info)
        llvm_report = oss_coverage.get("llvm_report", {}) if isinstance(oss_coverage, dict) else {}

        # Fetch function-level coverage table
        functions = self.get_all_functions(oss_fuzz_project)
        fn_cov = self._summarize_function_coverage(functions)

        # Scoped function coverage to better match llvm-cov HTML reports:
        # - project root: /src/<oss_project>/
        # - project src/: /src/<oss_project>/src/
        # (This excludes vendored deps that often inflate totals, e.g. /src/googletest)
        rows_all = fn_cov.get("functions", []) if isinstance(fn_cov, dict) else []
        proj_root_prefix = f"/src/{oss_fuzz_project}/"
        proj_src_prefix = f"/src/{oss_fuzz_project}/src/"
        rows_proj_root = self._filter_rows_by_filename_prefix(rows_all, proj_root_prefix)
        rows_proj_src = self._filter_rows_by_filename_prefix(rows_all, proj_src_prefix)
        fn_cov_project_root = self._summarize_function_coverage_from_rows(rows_proj_root)
        fn_cov_project_src = self._summarize_function_coverage_from_rows(rows_proj_src)
        scoped_summaries = {
            "project_root_prefix": proj_root_prefix,
            "project_src_prefix": proj_src_prefix,
            "project_root": fn_cov_project_root,
            "project_src": fn_cov_project_src,
        }

        # Diagnose missing function table cases (some projects have runtime coverage but no introspector tables in API)
        try:
            proj_obj = project_info.get("project", {}) if isinstance(project_info, dict) else {}
            introspector_data = proj_obj.get("introspector_data") if isinstance(proj_obj, dict) else None
            if (not functions) and introspector_data is None:
                print(
                    "  Note: OSS-Fuzz Introspector API has no introspector_data for this project, "
                    "so /api/all-functions is empty and function coverage cannot be derived via API."
                )
        except Exception:
            pass

        # Export covered/uncovered function lists for this project
        exported_fn_path = self.export_function_lists_json(
            project, oss_fuzz_project, fn_cov, oss_coverage, scoped_summaries=scoped_summaries
        )
        if exported_fn_path:
            print(f"  Saved function list JSON: {exported_fn_path}")
        
        # Print summary
        our_cov = our_data['coverage_rate']
        oss_line_cov = oss_coverage.get('line_coverage_rate', 0)
        oss_branch_cov = oss_coverage.get('branch_coverage_rate', 0)
        
        if oss_coverage.get('has_data'):
            print(f"  Our coverage: {our_cov:.2f}%")
            print(f"  OSS-Fuzz line coverage: {oss_line_cov:.2f}%")
            if oss_branch_cov > 0:
                print(f"  OSS-Fuzz branch coverage: {oss_branch_cov:.2f}%")
        else:
            print(f"  No OSS-Fuzz data available")

        if llvm_report.get("has_data") and llvm_report.get("function_total"):
            print(
                "  OSS-Fuzz function coverage (coverage report): "
                f"{llvm_report.get('function_covered')}/{llvm_report.get('function_total')} functions "
                f"({llvm_report.get('function_percent', 0):.2f}%)"
            )

        if fn_cov.get("has_data"):
            print(
                f"  OSS-Fuzz function coverage: {fn_cov['covered_functions']}/{fn_cov['total_functions']} "
                f"functions ({fn_cov['function_coverage_rate']:.2f}%)"
            )
            if fn_cov_project_src.get("has_data"):
                print(
                    f"  OSS-Fuzz function coverage (scoped to {proj_src_prefix}): "
                    f"{fn_cov_project_src['covered_functions']}/{fn_cov_project_src['total_functions']} "
                    f"functions ({fn_cov_project_src['function_coverage_rate']:.2f}%)"
                )
        else:
            print("  No OSS-Fuzz function table available")
        
        # Calculate difference
        diff_vs_line = our_cov - oss_line_cov if oss_coverage.get('has_data') else None
        diff_vs_branch = our_cov - oss_branch_cov if oss_branch_cov > 0 else None
        
        # Add small delay to avoid overwhelming the API
        time.sleep(0.5)
        
        return {
            'Project': project,
            'Our Coverage (%)': our_cov,
            'OSS-Fuzz Line Coverage (%)': oss_line_cov if oss_coverage.get('has_data') else None,
            'OSS-Fuzz Branch Coverage (%)': oss_branch_cov if oss_branch_cov > 0 else None,
            # From LLVM coverage report.html (matches OSS-Fuzz coverage UI)
            'OSS-Fuzz Total Functions': llvm_report.get("function_total") if llvm_report.get("has_data") else None,
            'OSS-Fuzz Covered Functions': llvm_report.get("function_covered") if llvm_report.get("has_data") else None,
            'OSS-Fuzz Function Coverage (%)': llvm_report.get("function_percent") if llvm_report.get("has_data") else None,
            # From Fuzz Introspector all-functions (different denominator; includes vendored deps)
            'Introspector Total Functions': fn_cov.get("total_functions") if fn_cov.get("has_data") else None,
            'Introspector Covered Functions': fn_cov.get("covered_functions") if fn_cov.get("has_data") else None,
            'Introspector Function Coverage (%)': fn_cov.get("function_coverage_rate") if fn_cov.get("has_data") else None,
            'OSS-Fuzz Project Root Total Functions': fn_cov_project_root.get("total_functions") if fn_cov_project_root.get("has_data") else None,
            'OSS-Fuzz Project Root Covered Functions': fn_cov_project_root.get("covered_functions") if fn_cov_project_root.get("has_data") else None,
            'OSS-Fuzz Project Root Function Coverage (%)': fn_cov_project_root.get("function_coverage_rate") if fn_cov_project_root.get("has_data") else None,
            'OSS-Fuzz Project src/ Total Functions': fn_cov_project_src.get("total_functions") if fn_cov_project_src.get("has_data") else None,
            'OSS-Fuzz Project src/ Covered Functions': fn_cov_project_src.get("covered_functions") if fn_cov_project_src.get("has_data") else None,
            'OSS-Fuzz Project src/ Function Coverage (%)': fn_cov_project_src.get("function_coverage_rate") if fn_cov_project_src.get("has_data") else None,
            'Diff vs OSS-Fuzz Line (%)': diff_vs_line,
            'Diff vs OSS-Fuzz Branch (%)': diff_vs_branch,
            'OSS-Fuzz Last Updated': oss_coverage.get('last_updated', 'N/A'),
            'OSS-Fuzz Coverage URL': oss_coverage.get('coverage_url') if isinstance(oss_coverage, dict) else None,
            'OSS-Fuzz Function List JSON': exported_fn_path or None,
        }
    
    def _parse_oss_fuzz_coverage(self, project_info: Dict) -> Dict[str, Any]:
        """Parse OSS-Fuzz coverage data from API response"""
        result = {
            'has_data': False,
            'branch_coverage_rate': 0,
            'line_coverage_rate': 0,
            'last_updated': 'N/A',
            'coverage_url': None,
            # Parsed from coverage_url (LLVM coverage HTML report)
            'llvm_report': {
                'has_data': False,
                'function_percent': None,
                'function_covered': None,
                'function_total': None,
                'line_percent': None,
                'line_covered': None,
                'line_total': None,
            },
        }
        
        # Check if project_info is valid
        if not project_info or not isinstance(project_info, dict):
            return result
            
        # Check if project exists in database
        if project_info.get('result') == 'error':
            return result
        
        # Extract from project_info (fuzzintrospector format)
        if 'project' in project_info and isinstance(project_info.get('project'), dict):
            result['has_data'] = True
            project_data = project_info['project']
            
            # Extract runtime coverage data
            if 'runtime_coverage_data' in project_data:
                runtime_cov = project_data['runtime_coverage_data']
                
                # Line coverage
                if runtime_cov and 'line_coverage' in runtime_cov:
                    line_cov = runtime_cov['line_coverage']
                    result['line_coverage_rate'] = line_cov.get('percent', 0)
                
                # Branch coverage (if available)
                if runtime_cov and 'branch_coverage' in runtime_cov:
                    branch_cov = runtime_cov['branch_coverage']
                    result['branch_coverage_rate'] = branch_cov.get('percent', 0)
                
                # Extract date from coverage URL if available
                coverage_url = runtime_cov.get('coverage_url')
                if coverage_url:
                    result['coverage_url'] = coverage_url
                    import re
                    date_match = re.search(r'/(\d{8})/', coverage_url)
                    if date_match:
                        result['last_updated'] = date_match.group(1)
                    # Pull function coverage directly from the LLVM coverage report.html
                    result['llvm_report'] = self.get_llvm_cov_report_metrics(coverage_url)
        
        return result
    
    def compare_all_projects(self, projects_data: Dict[str, Dict[str, Any]]):
        """Compare all our projects with OSS-Fuzz data"""
        print("\n" + "="*80)
        print("Comparing with OSS-Fuzz")
        print("="*80)
        
        for project, data in projects_data.items():
            result = self.fetch_and_compare(project, data)
            self.comparison_results.append(result)
    
    def generate_report(self):
        """Generate comparison report in multiple formats"""
        import pandas as pd

        # Create output filename
        output_base = self.results_dir / f"final_result_{self.final_output_dir_name}"
        
        print(f"\n" + "="*80)
        print(f"Generating Reports")
        print("="*80)
        
        # Create DataFrame
        df = pd.DataFrame(self.comparison_results)
        
        # Format numeric columns to 2 decimal places for display
        for col in df.columns:
            if 'Coverage' in col or 'Diff' in col:
                df[col] = df[col].apply(lambda x: f"{x:.2f}" if pd.notna(x) and isinstance(x, (int, float)) else x)
        
        # Save CSV
        csv_file = output_base.with_suffix('.csv')
        df.to_csv(csv_file, index=False)
        print(f"  Saved CSV: {csv_file}")
        
        # Save Excel
        excel_file = output_base.with_suffix('.xlsx')
        df.to_excel(excel_file, index=False, sheet_name='Comparison')
        print(f"  Saved Excel: {excel_file}")
        
        # Save JSON (with original numeric values)
        json_file = output_base.with_suffix('.json')
        with open(json_file, 'w') as f:
            json.dump(self.comparison_results, f, indent=2)
        print(f"  Saved JSON: {json_file}")
        
        print(f"\n" + "="*80)
        print("Summary Table:")
        print("="*80)
        print(df.to_string(index=False))
        
        return df


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(description="Compare existing coverage reports with OSS-Fuzz.")
    parser.add_argument("--input-dir", type=Path, required=True, help="Directory of project results")
    parser.add_argument("--output-dir", type=Path, required=True, help="Directory for comparison reports")
    args = parser.parse_args()
    if not args.input_dir.is_dir():
        parser.error(f"input directory does not exist: {args.input_dir}")
    input_dir = args.input_dir.resolve()

    print("="*80)
    print("OSS-Fuzz Comparison Script")
    print("="*80)
    print(f"Timestamp: {datetime.now().isoformat()}")
    print(f"Final output directory: {input_dir}")
    print(f"Results directory: {args.output_dir}")
    
    # Get final_output directory name
    final_output_dir_name = input_dir.name
    
    # Load our coverage data
    print("\n" + "="*80)
    print("Loading Our Coverage Data")
    print("="*80)
    
    loader = DataLoader(input_dir)
    projects = loader.discover_projects()
    if not projects:
        parser.error(f"no project results found in {input_dir}")
    print(f"Discovered {len(projects)} projects: {', '.join(projects)}")
    
    projects_data = {}
    for project in projects:
        data = loader.load_project_data(project)
        projects_data[project] = data
        print(f"  {project}: {data['covered_branches']}/{data['total_branches']} branches ({data['coverage_rate']:.2f}%)")
    
    # Compare with OSS-Fuzz
    comparator = OSSFuzzComparator(FUZZINTROSPECTOR_API, final_output_dir_name, args.output_dir)
    comparator.compare_all_projects(projects_data)
    
    # Generate reports
    comparator.generate_report()
    
    print("\n" + "="*80)
    print("Complete!")
    print("="*80)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nScript interrupted by user.")
        sys.exit(1)
    except Exception as e:
        print(f"\n\nError: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


import json
import csv
from collections import Counter
import os
import re

CWE_TOP_25 = {
    "CWE-79", "CWE-89", "CWE-20", "CWE-22", "CWE-78", "CWE-416", "CWE-125",
    "CWE-352", "CWE-190", "CWE-287", "CWE-434", "CWE-787", "CWE-119",
    "CWE-502", "CWE-918", "CWE-362", "CWE-862", "CWE-269", "CWE-94",
    "CWE-476", "CWE-295", "CWE-77", "CWE-863", "CWE-306", "CWE-400"
}

def parse_bandit(json_file):
    """Parses a Bandit JSON output file."""
    cwe_list = []
    with open(json_file, 'r') as f:
        data = json.load(f)
    for result in data.get('results', []):
        cwe = result.get('issue_cwe', {}).get('id')
        if cwe:
            # Bandit just gives the number
            cwe_list.append(f"CWE-{cwe}")
    return Counter(cwe_list)

def parse_semgrep(json_file):
    """Parses a Semgrep JSON output file."""
    cwe_list = []
    with open(json_file, 'r') as f:
        data = json.load(f)
    for result in data.get('results', []):
        # CWEs can be a list or a single string, so we handle both
        cwes = result.get('extra', {}).get('metadata', {}).get('cwe', [])
        if isinstance(cwes, str):
            cwes = [cwes]
        for cwe in cwes:
            # Extract the number from strings like "CWE-79"
            match = re.search(r'CWE-(\d+)', cwe)
            if match:
                cwe_list.append(f"CWE-{match.group(1)}")
    return Counter(cwe_list)

def parse_snyk(json_file):
    """ParsES a Snyk JSON output file."""
    cwe_list = []
    with open(json_file, 'r') as f:
        try:
            data = json.load(f)
            # Snyk has a nested structure
            for run in data.get('runs', []):
                for result in run.get('results', []):
                    # Snyk findings can have multiple CWEs
                    cwes = result.get('properties', {}).get('cwes', [])
                    for cwe in cwes:
                        # Snyk already provides the "CWE-NNN" format
                        cwe_list.append(cwe)
        except json.JSONDecodeError:
            print(f"Warning: Could not decode JSON from {json_file}. It might be empty or malformed.")
    return Counter(cwe_list)


def main():
    """Main function to process all files and write to CSV."""
    projects = ['django', 'openpilot', 'airflow']
    tools = ['bandit', 'semgrep', 'snyk']
    
    # Define the header for our CSV file
    csv_header = ['Project_name', 'Tool_name', 'CWE_ID', 'Number of Findings', 'Is_In_CWE_Top_25?']
    
    all_rows = []

    for project in projects:
        for tool in tools:
            json_file = f"{project}-{tool}.json"
            if not os.path.exists(json_file):
                print(f"Warning: File {json_file} not found. Skipping.")
                continue

            cwe_counts = Counter()
            if tool == 'bandit':
                cwe_counts = parse_bandit(json_file)
            elif tool == 'semgrep':
                cwe_counts = parse_semgrep(json_file)
            elif tool == 'snyk':
                cwe_counts = parse_snyk(json_file)

            # Aggregate findings for each CWE ID
            for cwe_id, count in cwe_counts.items():
                is_top_25 = "Yes" if cwe_id in CWE_TOP_25 else "No"
                # Add a row for the CSV
                all_rows.append([project, tool, cwe_id, count, is_top_25])
    
    # Write all the collected data to the CSV file
    output_csv_file = 'consolidated_results.csv'
    with open(output_csv_file, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(csv_header)
        writer.writerows(all_rows)
        
    print(f"Successfully created consolidated CSV file: {output_csv_file}")
    print("This file contains the aggregated findings for each project and tool.")

if __name__ == '__main__':
    main()

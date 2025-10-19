import pandas as pd
import matplotlib.pyplot as plt

EXPECTED_TOOLS = ['bandit', 'semgrep', 'snyk']

# --- Tool-level CWE Coverage Analysis ---
def analyze_cwe_coverage(df):
    """
    Analyzes and visualizes the CWE Top 25 coverage for each tool.
    """
    print("--- Tool-level CWE Coverage Analysis ---")
    
    top_25_findings = df[df['Is_In_CWE_Top_25?'] == 'Yes']
    tool_cwes_found = top_25_findings.groupby('Tool_name')['CWE_ID'].nunique()
    total_top_25 = 25
    tool_coverage_percent = (tool_cwes_found / total_top_25) * 100
    
    # Create a series with all expected tools, initialized to 0.0
    final_coverage = pd.Series(0.0, index=EXPECTED_TOOLS)
    # Update it with the values we actually found
    final_coverage.update(tool_coverage_percent)
    
    print("CWE Top 25 Coverage (%):")
    print(final_coverage.to_string(float_format="%.1f"))
    print("\n")
    
    plt.figure(figsize=(10, 6))
    ax = final_coverage.plot(kind='bar', color=['#1f77b4', '#ff7f0e', '#2ca02c'])
    plt.title('CWE Top 25 Coverage by Tool', fontsize=16)
    plt.ylabel('Coverage (%)', fontsize=12)
    plt.xlabel('Tool Name', fontsize=12)
    plt.xticks(rotation=0)
    plt.ylim(0, max(50, final_coverage.max() * 1.2)) # Adjust y-axis limit
    
    for p in ax.patches:
        ax.annotate(f"{p.get_height():.1f}%", (p.get_x() + p.get_width() / 2., p.get_height()),
                    ha='center', va='center', xytext=(0, 9), textcoords='offset points')
                    
    plt.tight_layout()
    plt.savefig('tool_coverage.png')

# --- Pairwise Agreement (IoU) Analysis ---
def analyze_iou(df):
    """
    Calculates and prints the Pairwise IoU (Jaccard Index) matrix for all expected tools.
    """
    print("--- Pairwise Agreement (IoU) Analysis ---")
    
    tool_cwe_sets = {}
    
    # Get the set of all unique CWEs found by each tool
    for tool in EXPECTED_TOOLS:
        # If a tool has no findings, this will correctly result in an empty set
        tool_cwe_sets[tool] = set(df[df['Tool_name'] == tool]['CWE_ID'])

    # Create an empty DataFrame for the IoU matrix
    iou_matrix = pd.DataFrame(index=EXPECTED_TOOLS, columns=EXPECTED_TOOLS, dtype=float)
    
    def iou(set1, set2):
        intersection = len(set1.intersection(set2))
        union = len(set1.union(set2))
        return intersection / union if union > 0 else 0
    
    # Fill the matrix
    for t1 in EXPECTED_TOOLS:
        for t2 in EXPECTED_TOOLS:
            iou_matrix.loc[t1, t2] = iou(tool_cwe_sets[t1], tool_cwe_sets[t2])
            
    print("Pairwise IoU Matrix (Jaccard Index):")
    print(iou_matrix.to_string(float_format="%.4f"))
    print("\n")
    return iou_matrix

def main():
    """Main function to run all analyses."""
    csv_file = 'consolidated_results.csv'
    try:
        df = pd.read_csv(csv_file)
    except FileNotFoundError:
        print(f"Error: {csv_file} not found. Did you run parse_results.py first?")
        return
    
    analyze_cwe_coverage(df)
    analyze_iou(df)
    
if __name__ == '__main__':
    main()

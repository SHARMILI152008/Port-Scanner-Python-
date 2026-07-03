"""
SQL Injection Vulnerability Scanner
This tool scans for potential SQL injection vulnerabilities in Python code.
"""

import re
import os
from typing import List, Dict, Tuple
from pathlib import Path


class SQLInjectionScanner:
    """Scanner to detect potential SQL injection vulnerabilities"""
    
    def __init__(self):
        # Patterns that indicate potential SQL injection vulnerabilities
        self.vulnerable_patterns = [
            # String concatenation with user input
            (r'.*\+\s*["\']SELECT|INSERT|UPDATE|DELETE|DROP["\']', 'String concatenation with SQL keywords'),
            (r'.*\+\s*variable.*["\']SELECT|INSERT|UPDATE|DELETE["\']', 'Variable concatenation with SQL keywords'),
            (r'query\s*=\s*["\'].*\{.*\}.*["\']\.format\(', 'Using .format() with user input in SQL'),
            (r'query\s*=\s*f["\'].*\{.*\}.*["\']', 'Using f-strings with user input in SQL'),
            
            # execute() with string concatenation
            (r'execute\s*\(\s*["\'].*\+.*["\']', 'execute() with concatenated strings'),
            (r'execute\s*\(\s*f["\'].*\{.*\}.*["\']', 'execute() with f-string containing variables'),
            
            # Direct string formatting
            (r'WHERE\s+.*=\s*["\']?%s["\']?\s*%\s*', 'String formatting with % operator'),
            
            # Unsafe query patterns
            (r'(SELECT|INSERT|UPDATE|DELETE|DROP).*from\s+user_input', 'Direct user input in query'),
            (r'query\s*=\s*.*\+.*request\.(args|form|json)', 'Query built from request parameters'),
        ]
        
        self.safe_patterns = [
            r'execute\s*\(\s*["\'].*[?%s:]["\'].*,\s*\[', 'Parameterized query with list',
            r'execute\s*\(\s*["\'].*[?%s:]["\'].*,\s*\(', 'Parameterized query with tuple',
            r'prepared.*statement', 'Using prepared statements',
        ]
    
    def scan_file(self, filepath: str) -> List[Dict]:
        """
        Scan a single Python file for SQL injection vulnerabilities
        
        Args:
            filepath: Path to the Python file to scan
            
        Returns:
            List of vulnerabilities found
        """
        vulnerabilities = []
        
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            
            for line_num, line in enumerate(lines, 1):
                # Skip comments and empty lines
                if line.strip().startswith('#') or not line.strip():
                    continue
                
                # Check for vulnerable patterns
                for pattern, description in self.vulnerable_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        # Check if it's actually safe (false positive check)
                        if not any(re.search(safe_pat, line, re.IGNORECASE) 
                                  for safe_pat, _ in self.safe_patterns):
                            vulnerabilities.append({
                                'file': filepath,
                                'line': line_num,
                                'code': line.strip(),
                                'issue': description,
                                'severity': 'HIGH'
                            })
        
        except Exception as e:
            print(f"Error scanning file {filepath}: {e}")
        
        return vulnerabilities
    
    def scan_directory(self, directory: str) -> List[Dict]:
        """
        Scan all Python files in a directory for SQL injection vulnerabilities
        
        Args:
            directory: Path to the directory to scan
            
        Returns:
            List of all vulnerabilities found
        """
        all_vulnerabilities = []
        
        for filepath in Path(directory).rglob('*.py'):
            vulnerabilities = self.scan_file(str(filepath))
            all_vulnerabilities.extend(vulnerabilities)
        
        return all_vulnerabilities
    
    def generate_report(self, vulnerabilities: List[Dict]) -> str:
        """
        Generate a formatted report of vulnerabilities
        
        Args:
            vulnerabilities: List of vulnerabilities found
            
        Returns:
            Formatted report string
        """
        if not vulnerabilities:
            return "✓ No SQL injection vulnerabilities detected!"
        
        report = f"\n{'='*70}\n"
        report += f"SQL INJECTION VULNERABILITY REPORT\n"
        report += f"{'='*70}\n"
        report += f"Total Vulnerabilities Found: {len(vulnerabilities)}\n\n"
        
        for idx, vuln in enumerate(vulnerabilities, 1):
            report += f"{idx}. FILE: {vuln['file']}\n"
            report += f"   LINE: {vuln['line']}\n"
            report += f"   SEVERITY: {vuln['severity']}\n"
            report += f"   ISSUE: {vuln['issue']}\n"
            report += f"   CODE: {vuln['code']}\n"
            report += f"{'-'*70}\n"
        
        return report
    
    def suggest_fix(self, vulnerability: Dict) -> str:
        """
        Suggest a fix for a given vulnerability
        
        Args:
            vulnerability: The vulnerability to suggest a fix for
            
        Returns:
            Suggested fix string
        """
        code = vulnerability['code']
        issue = vulnerability['issue']
        
        suggestions = {
            'String concatenation': 'Use parameterized queries instead of string concatenation.',
            'f-string': 'Replace f-strings with parameterized queries (?, %, or :name).',
            'format()': 'Use parameterized queries instead of .format() method.',
            'execute()': 'Always use parameterized queries with execute() method.',
        }
        
        for key, suggestion in suggestions.items():
            if key.lower() in issue.lower():
                return f"FIX: {suggestion}\n\nEXAMPLE:\n  VULNERABLE: cur.execute(f'SELECT * FROM users WHERE id = {user_id}')\n  SAFE: cur.execute('SELECT * FROM users WHERE id = ?', (user_id,))"
        
        return "FIX: Use parameterized queries with placeholders (?, %, or :name) instead of string concatenation."


class VulnerableSQLExamples:
    """Collection of vulnerable and safe SQL patterns for demonstration"""
    
    @staticmethod
    def get_examples() -> Dict[str, Dict]:
        """Get examples of vulnerable and safe patterns"""
        return {
            'example_1': {
                'vulnerable': "cur.execute(f'SELECT * FROM users WHERE username = {username}')",
                'safe': "cur.execute('SELECT * FROM users WHERE username = ?', (username,))",
                'description': 'Using f-strings in SQL queries'
            },
            'example_2': {
                'vulnerable': "query = 'SELECT * FROM products WHERE id = ' + str(product_id)",
                'safe': "cur.execute('SELECT * FROM products WHERE id = ?', (product_id,))",
                'description': 'String concatenation in SQL queries'
            },
            'example_3': {
                'vulnerable': "cur.execute('SELECT * FROM users WHERE name = \\'%s\\'' % username)",
                'safe': "cur.execute('SELECT * FROM users WHERE name = %s', (username,))",
                'description': 'Using % string formatting'
            },
            'example_4': {
                'vulnerable': "query = f'DELETE FROM users WHERE id = {user_id}'",
                'safe': "cur.execute('DELETE FROM users WHERE id = ?', (user_id,))",
                'description': 'Dangerous operations with user input'
            },
        }


def main():
    """Main function to demonstrate the SQL Injection Scanner"""
    import sys
    
    print("\n" + "="*70)
    print("SQL INJECTION VULNERABILITY SCANNER")
    print("="*70 + "\n")
    
    if len(sys.argv) > 1:
        target = sys.argv[1]
        
        scanner = SQLInjectionScanner()
        
        if os.path.isfile(target):
            print(f"Scanning file: {target}\n")
            vulnerabilities = scanner.scan_file(target)
        elif os.path.isdir(target):
            print(f"Scanning directory: {target}\n")
            vulnerabilities = scanner.scan_directory(target)
        else:
            print(f"Error: {target} is not a valid file or directory")
            return
        
        # Generate and display report
        report = scanner.generate_report(vulnerabilities)
        print(report)
        
        # Show fixes for first few vulnerabilities
        if vulnerabilities:
            print("\nSUGGESTED FIXES:\n")
            for vuln in vulnerabilities[:3]:
                print(f"Issue at {vuln['file']}:{vuln['line']}")
                print(scanner.suggest_fix(vuln))
                print("-"*70 + "\n")
    else:
        # Show usage and examples
        print("USAGE: python sql_injection_scanner.py <file_or_directory>\n")
        print("VULNERABLE vs SAFE PATTERNS:\n")
        
        examples = VulnerableSQLExamples.get_examples()
        for key, example in examples.items():
            print(f"{key.upper()}: {example['description']}")
            print(f"  VULNERABLE: {example['vulnerable']}")
            print(f"  SAFE:       {example['safe']}\n")


if __name__ == '__main__':
    main()

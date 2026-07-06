# SQL Injection Vulnerability Scanner

A comprehensive Python tool to detect and analyze potential SQL injection vulnerabilities in your codebase.

## 📋 Overview

This scanner identifies unsafe SQL patterns in Python code that could lead to SQL injection attacks. It analyzes your code for dangerous practices like string concatenation, f-strings, and unparameterized queries.

## ✨ Features

- **Comprehensive Scanning**: Detects multiple types of SQL injection vulnerabilities
- **Pattern Matching**: Uses regex patterns to identify unsafe SQL practices
- **Detailed Reports**: Generates detailed vulnerability reports with line numbers
- **Suggested Fixes**: Provides security recommendations for each vulnerability
- **Batch Processing**: Scan single files or entire directories
- **Examples**: Includes vulnerable vs. safe code patterns

## 🚀 Installation

```bash
# Clone the repository
git clone https://github.com/SHARMILI152008/Port-Scanner-Python-.git
cd Port-Scanner-Python-

# No external dependencies required - uses only Python standard library
```

## 📖 Usage

### View Examples and Usage Instructions:
```bash
python sql_injection_scanner.py
```

### Scan a Single File:
```bash
python sql_injection_scanner.py app.py
```

### Scan an Entire Directory:
```bash
python sql_injection_scanner.py ./src
```

## 🔍 Vulnerability Types Detected

1. **F-String Injection**: `f'SELECT * FROM users WHERE id = {user_id}'`
2. **String Concatenation**: `'SELECT * FROM users WHERE id = ' + str(id)`
3. **Format String Injection**: `'SELECT * FROM users WHERE id = {}'.format(id)`
4. **Percent String Formatting**: `'SELECT * FROM users WHERE id = %s' % id`
5. **Unsafe execute() Calls**: Direct user input in execute() methods
6. **Request Parameter Injection**: Building queries from request parameters

## ✅ Safe Patterns Recognized

The scanner recognizes and does NOT flag these safe patterns:

1. **Parameterized Queries with ?**:
   ```python
   cur.execute('SELECT * FROM users WHERE id = ?', (user_id,))
   ```

2. **Parameterized Queries with %**:
   ```python
   cur.execute('SELECT * FROM users WHERE id = %s', (user_id,))
   ```

3. **Named Parameterized Queries**:
   ```python
   cur.execute('SELECT * FROM users WHERE id = :id', {'id': user_id})
   ```

## 📊 Report Example

```
======================================================================
SQL INJECTION VULNERABILITY REPORT
======================================================================
Total Vulnerabilities Found: 2

1. FILE: app.py
   LINE: 45
   SEVERITY: HIGH
   ISSUE: Using f-strings with user input in SQL
   CODE: query = f'SELECT * FROM users WHERE username = {username}'
----------------------------------------------------------------------

2. FILE: app.py
   LINE: 78
   SEVERITY: HIGH
   ISSUE: String concatenation with SQL keywords
   CODE: query = 'SELECT * FROM products WHERE id = ' + str(product_id)
----------------------------------------------------------------------
```

## 🛠️ Program Structure

### Classes

#### `SQLInjectionScanner`
Main scanner class with the following methods:

- `scan_file(filepath)` - Scan a single Python file
- `scan_directory(directory)` - Recursively scan all Python files in a directory
- `generate_report(vulnerabilities)` - Create formatted vulnerability report
- `suggest_fix(vulnerability)` - Get fix suggestions for a vulnerability

#### `VulnerableSQLExamples`
Provides examples of vulnerable and safe SQL patterns:

- `get_examples()` - Returns dictionary of example patterns

## 💡 Examples

### Vulnerable Code
```python
# Example 1: F-string injection
username = input("Enter username: ")
cur.execute(f'SELECT * FROM users WHERE username = {username}')

# Example 2: String concatenation
product_id = request.args.get('id')
query = 'SELECT * FROM products WHERE id = ' + product_id
cur.execute(query)

# Example 3: Percent formatting
user_id = request.form.get('user_id')
cur.execute('SELECT * FROM users WHERE id = %s' % user_id)
```

### Safe Code
```python
# Example 1: Parameterized with ?
username = input("Enter username: ")
cur.execute('SELECT * FROM users WHERE username = ?', (username,))

# Example 2: Parameterized with %
product_id = request.args.get('id')
cur.execute('SELECT * FROM products WHERE id = %s', (product_id,))

# Example 3: Named parameters
user_id = request.form.get('user_id')
cur.execute('SELECT * FROM users WHERE id = :id', {'id': user_id})
```

## 🔒 Security Best Practices

1. **Always Use Parameterized Queries**: Never concatenate user input into SQL strings
2. **Use Prepared Statements**: Let the database engine handle query preparation
3. **Input Validation**: Validate and sanitize all user inputs
4. **Principle of Least Privilege**: Use database accounts with minimal required permissions
5. **Regular Security Audits**: Run this scanner regularly as part of your CI/CD pipeline

## 📝 Output Details

Each vulnerability report includes:

- **File**: Path to the vulnerable file
- **Line**: Line number where the vulnerability was found
- **Severity**: Risk level (HIGH, MEDIUM, LOW)
- **Issue**: Description of the vulnerability type
- **Code**: The actual vulnerable code snippet
- **Fix**: Suggested correction

## 🤝 Contributing

Feel free to fork this repository and submit pull requests with:
- New vulnerability pattern detections
- Bug fixes
- Documentation improvements
- Performance enhancements

## 📄 License

This project is open source and available for educational and security research purposes.

## ⚠️ Disclaimer

This tool is designed for security analysis and educational purposes. Use it to identify and fix vulnerabilities in your own code. Always follow responsible disclosure practices.

## 📞 Support

For issues, questions, or suggestions, please open an issue on the GitHub repository.

---

**Repository**: https://github.com/SHARMILI152008/Port-Scanner-Python-

**Author**: SHARMILI152008

**Last Updated**: 2026-07-03

## Usage

```bash
python3 sql_injection_scanner.py
```


from flask import Flask, request, jsonify, send_file
import ast
import re
import os
import requests

app = Flask(__name__)


# ============================================================
# PYTHON CODE ANALYZER
# ============================================================

def analyze_python_code(code):
    issues = []
    suggestions = []

    metrics = {
        "total_lines": 0,
        "code_lines": 0,
        "functions": 0,
        "classes": 0,
        "loops": 0,
        "cyclomatic_complexity": 1,
        "complexity_level": "Low"
    }

    lines = code.splitlines()

    metrics["total_lines"] = len(lines)

    metrics["code_lines"] = len([
        line for line in lines
        if line.strip() and not line.strip().startswith("#")
    ])

    # --------------------------------------------------------
    # SYNTAX ANALYSIS
    # --------------------------------------------------------

    try:
        tree = ast.parse(code)
        syntax_valid = True

    except SyntaxError as e:

        issues.append({
            "type": "Syntax Error",
            "severity": "Critical",
            "line": e.lineno or 1,
            "message": e.msg or "Invalid Python syntax.",
            "suggestion": "Check indentation, brackets, colons and Python syntax.",
            "explanation": {
                "what_is_wrong": e.msg or "The Python code contains a syntax error.",
                "why_it_matters": "Python cannot execute code that contains syntax errors.",
                "recommended_action": "Check the indicated line and correct the syntax."
            }
        })

        return {
            "score": 20,
            "syntax_valid": False,
            "summary": "The code contains a syntax error and cannot be executed until it is fixed.",
            "issues": issues,
            "suggestions": suggestions,
            "metrics": metrics,
            "optimized_code": code,
            "senior_developer_explanation":
                "The Python parser detected a syntax error. Fix the reported line before analyzing runtime behavior."
        }

    # --------------------------------------------------------
    # BASIC METRICS
    # --------------------------------------------------------

    functions = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]

    classes = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef)
    ]

    loops = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.For, ast.While))
    ]

    metrics["functions"] = len(functions)
    metrics["classes"] = len(classes)
    metrics["loops"] = len(loops)

    # --------------------------------------------------------
    # HELPER FUNCTION
    # --------------------------------------------------------

    def add_issue(
        issue_type,
        severity,
        line,
        message,
        suggestion,
        what_is_wrong,
        why_it_matters,
        recommended_action
    ):

        issues.append({
            "type": issue_type,
            "severity": severity,
            "line": line,
            "message": message,
            "suggestion": suggestion,
            "explanation": {
                "what_is_wrong": what_is_wrong,
                "why_it_matters": why_it_matters,
                "recommended_action": recommended_action
            }
        })

    # --------------------------------------------------------
    # DIVISION BY ZERO
    # --------------------------------------------------------

    for node in ast.walk(tree):

        if isinstance(
            node,
            ast.BinOp
        ) and isinstance(
            node.op,
            (ast.Div, ast.FloorDiv, ast.Mod)
        ):

            if (
                isinstance(node.right, ast.Constant)
                and node.right.value == 0
            ):

                add_issue(
                    "Division By Zero",
                    "Critical",
                    node.lineno,
                    "Division by zero detected.",
                    "Validate the denominator before performing the operation.",
                    "The code attempts to divide or calculate a remainder using zero.",
                    "This will raise a ZeroDivisionError at runtime.",
                    "Check that the denominator is not zero before performing the operation."
                )

    # --------------------------------------------------------
    # DANGEROUS FUNCTIONS
    # --------------------------------------------------------

    dangerous_functions = {
        "eval": "Avoid eval() because it can execute arbitrary code.",
        "exec": "Avoid exec() with untrusted input.",
        "compile": "Be careful when dynamically compiling untrusted code."
    }

    for node in ast.walk(tree):

        if isinstance(node, ast.Call):

            if isinstance(node.func, ast.Name):

                function_name = node.func.id

                if function_name in dangerous_functions:

                    add_issue(
                        "Security Risk",
                        "High",
                        node.lineno,
                        f"Potentially unsafe function: {function_name}()",
                        dangerous_functions[function_name],
                        f"The code uses {function_name}(), which can be dangerous when processing untrusted input.",
                        "An attacker may be able to execute unintended code if unsafe input reaches this function.",
                        dangerous_functions[function_name]
                    )

    # --------------------------------------------------------
    # HARDCODED PASSWORD / SECRET
    # --------------------------------------------------------

    password_pattern = re.compile(
        r"(password|passwd|secret|api_key|apikey)"
        r"\s*=\s*['\"]",
        re.IGNORECASE
    )

    for index, line in enumerate(lines, start=1):

        if password_pattern.search(line):

            add_issue(
                "Hardcoded Secret",
                "High",
                index,
                "Possible hardcoded password or secret detected.",
                "Use environment variables or a secure secret manager.",
                "A password, API key or secret appears to be directly written in the source code.",
                "Anyone who can access the source code may also gain access to the secret.",
                "Move the secret to an environment variable or secure secret manager."
            )

    # --------------------------------------------------------
    # SQL INJECTION
    # --------------------------------------------------------

    for index, line in enumerate(lines, start=1):

        upper_line = line.upper()

        if (
            "SELECT" in upper_line
            and (
                "+" in line
                or "%" in line
                or ".FORMAT(" in upper_line
            )
        ):

            add_issue(
                "SQL Injection Risk",
                "Critical",
                index,
                "SQL query may be constructed using unsafe string formatting.",
                "Use parameterized queries instead of string concatenation or formatting.",
                "User-controlled data may be directly inserted into an SQL query.",
                "Attackers could manipulate the SQL query and access or modify database data.",
                "Use parameterized queries or prepared statements."
            )

    # --------------------------------------------------------
    # BARE EXCEPT
    # --------------------------------------------------------

    for node in ast.walk(tree):

        if isinstance(node, ast.ExceptHandler):

            if node.type is None:

                add_issue(
                    "Code Quality",
                    "Medium",
                    node.lineno,
                    "Bare except detected.",
                    "Catch specific exceptions instead of using bare except.",
                    "The code catches every possible exception without specifying the exception type.",
                    "This can hide unexpected programming errors and make debugging difficult.",
                    "Catch specific exceptions such as ValueError, TypeError or FileNotFoundError."
                )

    # --------------------------------------------------------
    # MUTABLE DEFAULT ARGUMENT
    # --------------------------------------------------------

    for function in functions:

        for default in function.args.defaults:

            if isinstance(
                default,
                (ast.List, ast.Dict, ast.Set)
            ):

                add_issue(
                    "Potential Bug",
                    "High",
                    function.lineno,
                    "Mutable default argument detected.",
                    "Use None as the default and create the object inside the function.",
                    "A list, dictionary or set is used as a function default argument.",
                    "The same mutable object can be reused across multiple function calls, causing unexpected behavior.",
                    "Use None as the default value and initialize the mutable object inside the function."
                )

    # --------------------------------------------------------
    # NESTED LOOP
    # --------------------------------------------------------

    for node in ast.walk(tree):

        if isinstance(
            node,
            (ast.For, ast.While)
        ):

            for child in ast.iter_child_nodes(node):

                if isinstance(
                    child,
                    (ast.For, ast.While)
                ):

                    add_issue(
                        "Performance",
                        "Medium",
                        node.lineno,
                        "Nested loop detected. Performance may be O(n²) or worse.",
                        "Consider using dictionaries, sets or optimized algorithms.",
                        "A loop is directly containing another loop.",
                        "Nested loops can become slow when processing large datasets.",
                        "Consider using a set or dictionary for O(1) average lookup instead of repeatedly scanning the data."
                    )

                    break

    # --------------------------------------------------------
    # LONG FUNCTION
    # --------------------------------------------------------

    for function in functions:

        if hasattr(function, "end_lineno"):

            length = (
                function.end_lineno
                - function.lineno
                + 1
            )

            if length > 30:

                add_issue(
                    "Maintainability",
                    "Low",
                    function.lineno,
                    f"Function '{function.name}' is very long ({length} lines).",
                    "Break the function into smaller reusable functions.",
                    f"The function '{function.name}' contains many lines of code.",
                    "Long functions are harder to understand, test and maintain.",
                    "Split the function into smaller functions with clear responsibilities."
                )

    # --------------------------------------------------------
    # PRINT DEBUGGING
    # --------------------------------------------------------

    for index, line in enumerate(lines, start=1):

        if re.search(r"\bprint\s*\(", line):

            suggestions.append({
                "line": index,
                "message":
                    "Consider using logging instead of print() "
                    "in production applications."
            })

    # --------------------------------------------------------
    # TODO DETECTION
    # --------------------------------------------------------

    for index, line in enumerate(lines, start=1):

        if "TODO" in line.upper():

            suggestions.append({
                "line": index,
                "message":
                    "TODO comment found. Consider completing or removing it."
            })

    # --------------------------------------------------------
    # COMPLEXITY
    # --------------------------------------------------------

    complexity = 1

    for node in ast.walk(tree):

        if isinstance(
            node,
            (
                ast.If,
                ast.For,
                ast.While,
                ast.And,
                ast.Or,
                ast.Try
            )
        ):

            complexity += 1

    metrics["cyclomatic_complexity"] = complexity

    if complexity <= 5:
        complexity_level = "Low"

    elif complexity <= 10:
        complexity_level = "Medium"

    else:
        complexity_level = "High"

    metrics["complexity_level"] = complexity_level

    # --------------------------------------------------------
    # SCORE
    # --------------------------------------------------------

    score = 100

    for issue in issues:

        severity = issue["severity"]

        if severity == "Critical":
            score -= 25

        elif severity == "High":
            score -= 15

        elif severity == "Medium":
            score -= 8

        elif severity == "Low":
            score -= 3

    score = max(
        0,
        min(100, score)
    )

    # --------------------------------------------------------
    # SUMMARY
    # --------------------------------------------------------

    if score >= 90:

        summary = (
            "Excellent code quality. "
            "Only minor improvements are recommended."
        )

    elif score >= 75:

        summary = (
            "Good code with some issues "
            "that should be reviewed."
        )

    elif score >= 50:

        summary = (
            "Moderate code quality. "
            "Several issues require attention."
        )

    else:

        summary = (
            "Poor code quality. "
            "Critical issues should be fixed immediately."
        )

    # --------------------------------------------------------
    # OPTIMIZATION ANALYSIS
    # --------------------------------------------------------

    optimization = {
        "before_time": "O(n)",
        "after_time": "O(n)",
        "before_space": "O(1)",
        "after_space": "O(1)",
        "optimizations": []
    }

    has_nested_loop = any(
        issue["type"] == "Performance"
        for issue in issues
    )

    if has_nested_loop:

        optimization["before_time"] = "O(n²)"
        optimization["after_time"] = "O(n)"

        optimization["optimizations"].append({
            "title": "Replace Nested Loops With Hash-Based Lookup",
            "explanation":
                "The nested loop repeatedly searches through the input. "
                "A set or dictionary can provide average O(1) lookup, "
                "reducing the overall algorithm from O(n²) to O(n).",
            "recommended_algorithm":
                "Hash Set / Hash Map",
            "benefit":
                "Much faster performance for large inputs."
        })

    # --------------------------------------------------------
    # OPTIMIZED CODE
    # --------------------------------------------------------

    optimized_code = generate_fixed_code(code)

    # --------------------------------------------------------
    # SENIOR DEVELOPER EXPLANATION
    # --------------------------------------------------------

    senior_explanation = (
        f"The code contains {len(issues)} detected issue(s). "
        f"The overall quality score is {score}/100. "
        f"The estimated cyclomatic complexity is "
        f"{complexity}, classified as {complexity_level}. "
    )

    if has_nested_loop:

        senior_explanation += (
            "A nested loop was detected. "
            "For large datasets, consider using a hash set or hash map "
            "to improve lookup performance."
        )

    elif issues:

        senior_explanation += (
            "Review the detected issues above and prioritize "
            "critical and high-severity problems first."
        )

    else:

        senior_explanation += (
            "No major problems were detected by the static analyzer. "
            "Continue following clean-code and security best practices."
        )

    return {
        "score": score,
        "syntax_valid": syntax_valid,
        "summary": summary,
        "issues": issues,
        "suggestions": suggestions,
        "metrics": metrics,
        "optimization": optimization,
        "optimized_code": optimized_code,
        "original_code": code,
        "senior_developer_explanation": senior_explanation
    }


# ============================================================
# AUTOMATIC CODE FIXER
# ============================================================

def generate_fixed_code(code):

    fixed_code = code

    # Add os import when environment variables are used
    secret_pattern = re.compile(
        r"(password|passwd|secret|api_key|apikey)"
        r"\s*=\s*['\"][^'\"]*['\"]",
        re.IGNORECASE
    )

    if secret_pattern.search(fixed_code):

        if "import os" not in fixed_code:

            fixed_code = "import os\n\n" + fixed_code

        fixed_code = secret_pattern.sub(
            lambda match:
                f"{match.group(1)} = os.getenv('{match.group(1).upper()}')",
            fixed_code
        )

    return fixed_code


# ============================================================
# OLLAMA AI
# ============================================================

OLLAMA_URL = "http://127.0.0.1:11434/api/generate"

OLLAMA_MODEL = "llama3.2:latest"


def call_ollama(prompt):

    try:

        response = requests.post(
            OLLAMA_URL,
            json={
                "model": OLLAMA_MODEL,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "temperature": 0.2
                }
            },
            timeout=120
        )

        response.raise_for_status()

        data = response.json()

        return data.get(
            "response",
            "Ollama returned an empty response."
        ).strip()

    except requests.exceptions.ConnectionError:

        return (
            "AI connection failed. "
            "Make sure Ollama is running."
        )

    except requests.exceptions.Timeout:

        return (
            "AI request timed out. "
            "The local model may need more time."
        )

    except Exception as e:

        return f"AI error: {str(e)}"


# ============================================================
# AI FUNCTIONS
# ============================================================

def ai_test_generation(code):

    prompt = f"""
You are an expert Python QA engineer.

Analyze this Python code and generate useful pytest test cases.

Return ONLY valid Python code.
Do not use Markdown fences.

Include:
1. Normal test cases
2. Edge cases
3. Boundary cases
4. Invalid input cases where appropriate

Use pytest.
Do not invent functions that do not exist.

CODE:
{code}
"""

    return call_ollama(prompt)


def ai_documentation_generation(code):

    prompt = f"""
You are a senior Python developer.

Generate professional documentation for this Python code.

Return plain text.

Include:
- Overview
- Functions/classes
- Parameters
- Return values
- Exceptions
- Usage example
- Important notes

CODE:
{code}
"""

    return call_ollama(prompt)


def ai_chat(code, question):

    prompt = f"""
You are CodeGuard AI, an expert senior software engineer.

Answer the user's question about the provided Python code.

Be accurate and explain clearly.

USER QUESTION:
{question}

PYTHON CODE:
{code}
"""

    return call_ollama(prompt)


# ============================================================
# AI ROUTES
# ============================================================

@app.route("/ai/test", methods=["POST"])
def ai_test():

    try:

        data = request.get_json(silent=True) or {}

        code = data.get("code", "")

        if not code.strip():

            return jsonify({
                "success": False,
                "error":
                    "Please enter or analyze some Python code first."
            }), 400

        result = ai_test_generation(code)

        return jsonify({
            "success": True,
            "model": OLLAMA_MODEL,
            "result": result
        })

    except Exception as e:

        return jsonify({
            "success": False,
            "error":
                f"Test generation error: {str(e)}"
        }), 500


@app.route("/ai/documentation", methods=["POST"])
def ai_documentation():

    try:

        data = request.get_json(silent=True) or {}

        code = data.get("code", "")

        if not code.strip():

            return jsonify({
                "success": False,
                "error":
                    "Please enter or analyze some Python code first."
            }), 400

        result = ai_documentation_generation(code)

        return jsonify({
            "success": True,
            "model": OLLAMA_MODEL,
            "result": result
        })

    except Exception as e:

        return jsonify({
            "success": False,
            "error":
                f"Documentation generation error: {str(e)}"
        }), 500


@app.route("/ai/chat", methods=["POST"])
def ai_chat_route():

    try:

        data = request.get_json(silent=True) or {}

        code = data.get("code", "")
        question = data.get("question", "")

        if not code.strip():

            return jsonify({
                "success": False,
                "error":
                    "Please enter or analyze some Python code first."
            }), 400

        if not question.strip():

            return jsonify({
                "success": False,
                "error":
                    "Please enter a question."
            }), 400

        result = ai_chat(
            code,
            question
        )

        return jsonify({
            "success": True,
            "model": OLLAMA_MODEL,
            "result": result
        })

    except Exception as e:

        return jsonify({
            "success": False,
            "error":
                f"AI chat error: {str(e)}"
        }), 500


@app.route("/ai/status", methods=["GET"])
def ai_status():

    try:

        response = requests.get(
            "http://127.0.0.1:11434/api/tags",
            timeout=5
        )

        if response.ok:

            models = response.json().get(
                "models",
                []
            )

            model_names = [
                model.get("name", "")
                for model in models
            ]

            return jsonify({
                "success": True,
                "ollama_running": True,
                "model": OLLAMA_MODEL,
                "model_available":
                    OLLAMA_MODEL in model_names,
                "models": model_names
            })

        return jsonify({
            "success": False,
            "ollama_running": False,
            "model": OLLAMA_MODEL
        })

    except Exception:

        return jsonify({
            "success": False,
            "ollama_running": False,
            "model": OLLAMA_MODEL
        })


# ============================================================
# MAIN PAGE
# ============================================================

@app.route("/")
def home():

    return send_file(
        os.path.join(
            app.root_path,
            "index.html"
        )
    )


# ============================================================
# ANALYZE API
# ============================================================

@app.route("/analyze", methods=["POST"])
def analyze():

    try:

        data = request.get_json(
            silent=True
        ) or {}

        code = data.get(
            "code",
            ""
        )

        language = data.get(
            "language",
            "python"
        )

        if not code.strip():

            return jsonify({
                "error":
                    "Please enter some code."
            }), 400

        if language.lower() != "python":

            return jsonify({
                "score": 0,
                "syntax_valid": False,
                "summary":
                    "The advanced analyzer currently supports Python.",
                "issues": [],
                "suggestions": [],
                "metrics": {},
                "optimization": {
                    "before_time": "--",
                    "after_time": "--",
                    "before_space": "--",
                    "after_space": "--",
                    "optimizations": []
                },
                "optimized_code": code,
                "original_code": code,
                "senior_developer_explanation":
                    "Currently, advanced static analysis is available for Python."
            })

        result = analyze_python_code(code)

        result["ai_enabled"] = True

        result["ai_model"] = OLLAMA_MODEL

        return jsonify(result)

    except Exception as e:

        return jsonify({
            "error":
                f"Analysis failed: {str(e)}"
        }), 500


# ============================================================
# RUN SERVER
# ============================================================

if __name__ == "__main__":

    print("\n==========================================")
    print("         CODEGUARD AI SERVER")
    print("  AI Code Review & Optimization Platform")
    print("==========================================")
    print("Open: http://127.0.0.1:5000")
    print("==========================================\n")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
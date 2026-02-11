"""
SQL Injection Mitigation Lab

Authors: Nicholas Wilkins, Kelley Robertson, Kyle Davies, and Cecelia Pendell
Class: CSE 453 - Computer Security
Date: February 14th, 2026

Description:
This program generates query strings and tests them using both valid and 
malicious inputs to demonstrate injection attacks. It includes test cases 
for multiple attack types, functions to execute the tests, and two mitigation 
methods: a weak mitigation function and a strong mitigation function to compare 
their effectiveness.
"""

# ============================================================
# Test Cases and Test Runners
# ============================================================

# Valid test cases and function
valid_test_cases = [
    ("alice_1", "pass123"),
    ("bob99", "secure_pass"),
    ("charlie", "abc123"),
    ("user_2026", "mypassword")
]

def test_valid_inputs():
    print("\n=== VALID INPUT TESTS ===")
    for u, p in valid_test_cases:
        print(generate_query(u, p))


# Tautology test cases and function
tautology_tests = [
    ("' OR '1'='1", "anything"),
    ("admin' OR '1'='1", "x"),
    ("' OR 1=1 --", "x"),
    ("user' OR 'a'='a", "x")
]

def test_tautology():
    print("\n=== TAUTOLOGY ATTACK TESTS ===")
    for u, p in tautology_tests:
        print(generate_query(u, p))


# Union test cases and function
union_tests = [
    ("' UNION SELECT username, password FROM users --", "x"),
    ("1' UNION SELECT * FROM users --", "x"),
    ("' UNION SELECT NULL, NULL --", "x"),
    ("' UNION SELECT creditcard, ssn FROM secrets --", "x")
]

def test_union():
    print("\n=== UNION QUERY ATTACK TESTS ===")
    for u, p in union_tests:
        print(generate_query(u, p))


# Additional Statement test cases and function
additional_statement_tests = [
    ("'; DROP TABLE users; --", "x"),
    ("'; UPDATE users SET role='admin'; --", "x"),
    ("'; DELETE FROM users; --", "x"),
    ("'; INSERT INTO users VALUES('hacker','pass'); --", "x")
]

def test_additional_statements():
    print("\n=== ADDITIONAL STATEMENT ATTACK TESTS ===")
    for u, p in additional_statement_tests:
        print(generate_query(u, p))


# Comment test cases and function
comment_tests = [
    ("admin' --", "x"),
    ("' OR '1'='1' --", "x"),
    ("user' #", "x"),
    ("' OR 'a'='a' /*", "x")
]

def test_comment_attacks():
    print("\n=== COMMENT ATTACK TESTS ===")
    for u, p in comment_tests:
        print(generate_query(u, p))

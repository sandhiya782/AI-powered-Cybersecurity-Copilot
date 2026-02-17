from engine import categorize_logs

files = ['mock_test.csv', 'mock_security_logs.csv', 'mock_cybersecurity_logs.csv', 'test_logs.csv']

for filename in files:
    try:
        result = categorize_logs(f'uploads/{filename}')
        print(f'OK {filename}: Critical={result["critical"]}, High={result["high"]}, Normal={result["normal"]}')
    except Exception as e:
        print(f'ERROR {filename}: {e}')

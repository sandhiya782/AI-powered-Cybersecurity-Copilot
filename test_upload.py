import requests
import json

# Test the upload endpoint
print("Testing the /upload endpoint...")
with open('uploads/mock_test.csv', 'rb') as f:
    files = {'file': f}
    response = requests.post('http://127.0.0.1:5000/upload', files=files)
    print(f"Status Code: {response.status_code}")
    print(f"Response: {json.dumps(response.json(), indent=2)}")

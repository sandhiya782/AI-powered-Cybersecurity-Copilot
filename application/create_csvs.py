import csv

# Create properly formatted CSV files with label and attack_cat columns

files_to_create = {
    'mock_test.csv': 'Test',
    'mock_security_logs.csv': 'Security',
    'mock_cybersecurity_logs.csv': 'Cyber',
    'test_logs.csv': 'Logs'
}

import os
os.chdir('uploads')

for filename in files_to_create.keys():
    with open(filename, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['proto', 'service', 'dur', 'label', 'attack_cat'])
        
        # Normal traffic (6 records, label=0)
        normal_services = [('tcp', 'http', 2.5), ('tcp', 'https', 1.8), ('tcp', 'ssh', 5.1), 
                          ('tcp', 'dns', 0.5), ('tcp', 'ftp', 3.2), ('tcp', 'smtp', 6.2)]
        for i, (proto, service, dur) in enumerate(normal_services):
            writer.writerow([proto, service, dur + i*0.1, 0, 'Normal'])
        
        # Critical attacks (10 records, label=1)
        critical_cats = ['DoS', 'Exploits', 'Backdoors', 'Analysis']
        for i in range(10):
            writer.writerow(['tcp', 'http', 10 + i*1.5, 1, critical_cats[i % 4]])
        
        # High alerts (5 records, label=1)
        high_cats = ['Fuzzers', 'Generic', 'Worms', 'Reconnaissance']
        for i in range(5):
            writer.writerow(['tcp', 'ssh', 5 + i*2, 1, high_cats[i % 4]])

print('✅ Created all CSV files with proper label and attack_cat columns:')
for fname in files_to_create.keys():
    print(f'  ✓ {fname}')

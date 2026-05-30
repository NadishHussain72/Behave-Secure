import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Rest of your existing code below...
from src.behave_secure.observer import BehaviorObserver
    

print("="*50)
print("BEHAVE SECURE - AI Security Library Test")
print("="*50)

# Create security guard
guard = BehaviorObserver(auto_heal=True)

# Test 1: Safe file operation
print("\n[TEST 1] Safe file write...")
with open("safe_test.txt", "w") as f:
    f.write("This is safe!")
print("✓ File created successfully")

# Test 2: Dangerous command (will be blocked)
print("\n[TEST 2] Dangerous command (should be BLOCKED)...")
import subprocess
result = subprocess.run(["rm", "-rf", "/"], capture_output=True)
print(f"Result: {result.stdout}")

# Test 3: Security report
print("\n[TEST 3] Security Report:")
report = guard.get_report()
print(f"Total threats detected: {report['total_threats']}")
for threat in report['threats']:
    print(f"  - {threat}")

# Clean up
guard.disable()
print("\n✓ All tests completed!")
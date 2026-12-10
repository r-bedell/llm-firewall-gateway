import os
import tempfile

# Send test-run logs to a throwaway temp folder instead of logs/security.jsonl.
# This runs before the app is imported, so the logger picks it up.
os.environ["SECURITY_LOG_FILE"] = os.path.join(tempfile.mkdtemp(), "security.jsonl")
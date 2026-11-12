import sys
from importlib.metadata import version

print("Python:", sys.version.split()[0])

for name in ["cryptography", "requests", "pydantic", "langgraph"]:
    print(name, "->", version(name))

import langgraph
print("LangGraph imported OK")
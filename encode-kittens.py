"""
Encode all the kitten pictures.

This puts the results into ./kitten-catalog
We also "publish" into ./kitten-catalog-published for ReST API use.

NOTE that you must then change all the Magic Cap strings in the
README.org and the examples/ directory to match!!

The corresponding Read Caps for each file are put in
data/kittens-anthology.txt
"""

import os
import shutil
import subprocess
from pathlib import Path

kittens = Path("data/kittens").absolute()
##collection = Path("data/root").absolute()
collection = Path("kitten-catalog").absolute()
publish_path = Path("kitten-catalog-published").absolute()

print(f"Encoding kittens in {kittens} to {collection}")

# now with "mcap anthology" we can encode a whole directory at once,
# and also get the anthology Magic Cap we need for the examples.
anthology_cap = subprocess.check_output([
    "./target/debug/mcap",
    "anthology", "create",
    "--publisher", "./kitten-catalog/",
    "data/kittens",
]).decode("utf8").strip()
print(anthology_cap)

print(f"publishing (overwriting {publish_path})")
shutil.rmtree(publish_path)
subprocess.check_output([
    "./target/debug/mcap",
    "export", collection, publish_path,
])

print("kittens:")
subprocess.run([
    "./target/debug/mcap",
    "--catalog", "./kitten-catalog/",
    "anthology", "list", anthology_cap,
])
print(f"anthology:\n{anthology_cap}")


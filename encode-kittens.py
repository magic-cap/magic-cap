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

print(f"Encoding kittens in {kittens} to {collection}")

caps = {}

ours = [
    "bruennhilde.jpeg",
    "cat-on-shoulder.jpeg",
    "kittens-in-basket.jpeg",
    "the-cook.jpeg",
    "three-jolly-kittens.jpeg",
]

for k in ours: # os.listdir(kittens):
    p = kittens / k
    # cargo run -- encrypt --catalog data/root path/to/kitten.jpeg
    args = [
        "cargo", "run", "--",
        "encrypt",
        "--publisher", collection,
        p,
    ]
    cap = subprocess.check_output(args)
    caps[k] = cap.strip().decode("utf8")

with Path("data/kittens-anthology.txt").open("w") as f:
    for k in sorted(caps.keys()):
        line = f"{caps[k]} {k}"
        print(line)
        f.write(line + "\n")

args = [
    "cargo", "run", "--",
    "encrypt",
    "--publisher", collection,
    Path("data/kittens-anthology.txt"),
]
cap = subprocess.check_output(args)
print(f"anthology: {cap}")
with open("data/kittens-anthology.txt.mcap", "w") as f:
    f.write("{}\n".format(cap))

print("publishing")
shutil.rmtree("kitten-catalog-published")
subprocess.check_output([
    "./target/debug/mcap",
    "export", collection, "kitten-catalog-published",
])



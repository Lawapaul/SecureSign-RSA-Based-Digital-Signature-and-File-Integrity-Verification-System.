import os
import time

import matplotlib.pyplot as plt
from cryptography.hazmat.primitives import hashes


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE_DIR = os.path.join(BASE_DIR, "samples", "hash_benchmark")


def hash_file(filepath):
    with open(filepath, "rb") as f:
        data = f.read()
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


def ensure_sample_dir():
    os.makedirs(SAMPLE_DIR, exist_ok=True)


def create_sample_files():
    ensure_sample_dir()
    files = []
    for i in range(1, 6):
        fname = os.path.join(SAMPLE_DIR, f"test{i}.txt")
        with open(fname, "w", encoding="utf-8") as f:
            f.write("A" * (i * 10000))
        files.append(fname)
    return files


def main():
    files = create_sample_files()
    sizes = []
    timings = []

    for file_path in files:
        size = os.path.getsize(file_path)
        start = time.time()
        hash_file(file_path)
        end = time.time()
        sizes.append(size)
        timings.append(end - start)

    plt.plot(sizes, timings)
    plt.xlabel("File Size (bytes)")
    plt.ylabel("Hash Time (seconds)")
    plt.title("SHA-256 Hash Performance Analysis")
    plt.show()


if __name__ == "__main__":
    main()

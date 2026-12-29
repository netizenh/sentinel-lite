# Sentinel Lite

A small Linux security auditing tool written in C.

## Building

On Debian/Ubuntu:

```bash
sudo apt install libssl-dev
make
```

## Usage

Sentinel commands:

```bash
./sentinel scan <path>
./sentinel hash <path>
./sentinel audit <path>
```

- `scan` – lists files with their type, size, permissions and owner.
- `hash` – calculates SHA-256 hashes for files in a directory or a single file.
- `audit` – runs a scan and prints a summary of potential issues.

## Examples

```bash
./sentinel scan ~/testdir
./sentinel hash ~/testdir/file.txt
./sentinel audit ~/testdir
```

## Checks

- Walk through directories recursively.
- Display basic file information.
- Find files with world-write permissions.
- Calculate SHA-256 hashes.
- Print a summary showing how many files were scanned and how many issues were found.
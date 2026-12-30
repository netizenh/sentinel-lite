# Sentinel Lite

A small Linux security auditing project written in C, built for learning purposes.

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
./sentinel check <file> <old-hash>
./sentinel --version
```

- `scan` – lists files with their type, size, owner, group and permissions.
- `hash` – calculates SHA-256 hashes for files in a directory or a single file.
- `audit` – runs a scan and prints a summary of potential issues.
- `check` – re-hashes a single file and shows if it changed.
- `--version` – shows the program version.

## Examples

```bash
./sentinel scan ~/testdir
./sentinel hash ~/testdir/file.txt
./sentinel audit ~/testdir
```

To see if a file has changed, save its hash first, then check it later:

```bash
./sentinel hash ~/testdir/file.txt
./sentinel check ~/testdir/file.txt <old-hash>
```

## Checks

- Walk through directories recursively.
- Display basic file information.
- Find files with world-write permissions (folders with the sticky bit are not flagged).
- List world-writable sockets as `INFO` in the audit.
- Flag SUID and SGID files.
- Calculate SHA-256 hashes.
- Print a summary showing how many files were scanned and how many issues were found.
- List up to 100 findings, and say when the list is cut off.
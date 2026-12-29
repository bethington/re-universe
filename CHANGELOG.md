# Changelog

## 2.0.0

The repository now does one thing: compare Diablo II functions across game versions.

- Removed the AI services, knowledge base, chat, monitoring, Ghidra server and ret-sync setup, and all reports and screenshots.
- The compare panel shows recorded data. Before, it filled gaps with random numbers.
- Functions with names made up by Ghidra (`FUN_...`) are no longer matched between different files.
- Versions count as identical only when the file is the same. Before, most versions sharing a file was enough.
- The page calls the API on its own address and works offline.
- A database password is now required, and ports are open to your own computer only.
- The Ghidra script stores version families as `Classic` and `LoD`, which the page needs.
- Added sample data and tests.

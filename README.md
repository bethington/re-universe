# Diablo II version comparison

Compare the functions in Diablo II's program files across game versions, from 1.00 to 1.14d. Pick a version and a file, and see where each function sits in every other version, how closely its signature matches, and how its size and structure changed.

It has three parts:

- a **Ghidra script** that records each program's functions in a PostgreSQL database
- a read-only **API** over that database
- a **web page** to browse and compare

**No game files are included.** You add your own copies.

## Start it

You need [Docker](https://docs.docker.com/get-docker/) with Compose.

```bash
git clone https://github.com/bethington/re-universe.git
cd re-universe
cp .env.example .env
```

Set `BSIM_DB_PASSWORD` in `.env` to a password of your own, then:

```bash
docker compose up -d --build --wait
```

Open <http://localhost:8083>. The database starts empty.

### Try it without game files

This loads a small made-up file called `Sample.dll`:

```bash
docker compose exec -T db psql -U bsim_user -d bsim < db/sample/sample-data.sql
```

To remove it and start again with an empty database, run `docker compose down -v` and then the `up` command above. This deletes everything in the database.

## Add your game files

You need [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) (tested with 12.2) and the Java version it asks for.

1. Copy `ghidra-scripts/db.env.example` to `ghidra-scripts/db.env` and set the same password as in `.env`.
2. In a Ghidra project, make one folder per game version, named after the version: `/1.00`, `/1.09d`, `/1.13c`.
3. Import that version's `.exe` and `.dll` files into its folder and analyze them.
4. In the Script Manager, add this repository's `ghidra-scripts` folder, then run `AddProgramToVersionDatabase.java`. It can add the open program, the whole project, or one version.

The same thing without Ghidra's windows, for one version (on Windows, use `analyzeHeadless.bat`):

```bash
# Import and analyze
<ghidra>/support/analyzeHeadless <project-folder> D2/1.13c -import <game-files>/1.13c/*.dll

# Add everything in the project to the database
<ghidra>/support/analyzeHeadless <project-folder> D2 -process -recursive -noanalysis -readOnly \
  -scriptPath "$PWD/ghidra-scripts" \
  -postScript AddProgramToVersionDatabase.java "Single Program (current)" true
```

`ResetVersionDatabase.java` empties the database.

## How matching works

Functions are matched **by name**, so results are only as good as the names in your Ghidra project. The score then says how much of the signature agrees. It does **not** compare the code itself:

| Score | Meaning |
| --- | --- |
| 1.00 | Both versions shipped the identical file |
| 0.95 | Same signature text |
| 0.88 | Same parameter count, return type and calling convention |
| 0.82 | Same parameter count and return type |
| 0.78 | Same parameter count |
| 0.75 | Same name; a signature is missing |
| 0.72 | Same calling convention only |
| 0.65 | Same name only |

Names that Ghidra makes up from an address or an export number, such as `FUN_6fd51000` or `Ordinal_10042`, are not matched between different files. Diablo II's export numbers changed between versions, so the same number is usually a different function. A name used more than once in a file is not matched either.

Click an address to compare two versions side by side: instructions, basic blocks, complexity, calls, stack frame, strings and globals. Those numbers come from Ghidra's analysis.

The database tables are named after Ghidra's BSim, but this is not a BSim server, and Ghidra's own BSim search can't use it.

## API

The page's address also serves the API:

| Request | Returns |
| --- | --- |
| `/api/versions` | Versions in the database |
| `/api/binaries?version=1.13c` | Files in one version |
| `/api/functions/cross-version/1.13c/D2Common.dll` | Each function of a file, with its match in every version |
| `/api/functions/details/1.13c/D2Common.dll/0x6FD51000` | Strings and globals one function uses |
| `/api/stats` | Counts |
| `/api/health` | Whether the database answers |

## Security

The ports are open to your own computer only, and the API has no login. Before you change `BIND_ADDRESS`, use a strong database password, and don't put the database port on the internet.

## Tests

With the site running and the sample data loaded into an empty database:

```bash
python3 tests/test_api.py
pip install playwright && playwright install chromium
python3 tests/test_page.py
```

GitHub Actions also runs the Ghidra script on two small DLLs built from `tests/sample.c`.

## License

[MIT](LICENSE). Diablo II belongs to Blizzard Entertainment. This project is not affiliated with or endorsed by Blizzard.

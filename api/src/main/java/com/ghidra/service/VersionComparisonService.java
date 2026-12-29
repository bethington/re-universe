package com.ghidra.service;

import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Compares the functions of one file across game versions.
 *
 * Functions are matched by name. The score says how well their signatures agree; it does
 * not compare the code itself. See "How matching works" in the README.
 */
@Service
public class VersionComparisonService {

    /**
     * Names Ghidra makes up from an address or an export number. Equal names in two builds only
     * mean equal numbers, and Diablo II's export numbers moved between versions.
     */
    private static final Pattern AUTO_NAME =
        Pattern.compile("^(thunk_)?((FUN|LAB|SUB|sub)_[0-9A-Fa-f]+|Ordinal_[0-9]+)$");

    private record Build(String version, long exeId, String md5) { }

    private record Fn(long id, String name, long address, String signature, Integer params,
                      String returnType, String convention, Map<String, Object> metrics) { }

    private final NamedParameterJdbcTemplate db;

    public VersionComparisonService(NamedParameterJdbcTemplate db) {
        this.db = db;
    }

    public Map<String, Object> stats() {
        return db.queryForMap("""
            SELECT (SELECT COUNT(DISTINCT game_version) FROM binary_versions) AS "versionCount",
                   (SELECT COUNT(DISTINCT name_exec) FROM exetable)           AS "fileCount",
                   (SELECT COUNT(*) FROM exetable)                            AS "executableCount"
            """, Map.of());
    }

    public List<Map<String, Object>> versions() {
        return db.queryForList("""
            SELECT gv.id, gv.version_string AS "versionString", gv.version_family AS "versionFamily",
                   gv.description
            FROM game_versions gv
            WHERE EXISTS (SELECT 1 FROM binary_versions bv WHERE bv.game_version = gv.id)
            ORDER BY gv.id
            """, Map.of());
    }

    public List<Map<String, Object>> binaries(String version) {
        List<Map<String, Object>> rows = db.queryForList("""
            SELECT e.name_exec AS "fileName", e.md5, e.sha256, a.val AS architecture,
                   gv.version_family AS "gameType", gv.version_string AS version
            FROM exetable e
            JOIN binary_versions bv ON bv.executable_id = e.id
            JOIN game_versions gv ON gv.id = bv.game_version
            LEFT JOIN archtable a ON a.id = e.architecture
            WHERE gv.version_string = :version
            ORDER BY LOWER(e.name_exec), e.id
            """, Map.of("version", version));
        for (Map<String, Object> row : rows) {
            String name = Objects.toString(row.get("fileName"), "");
            row.put("fullName", name);
            row.put("fileType", name.substring(name.lastIndexOf('.') + 1));
            row.put("category", fileCategory(name));
        }
        return rows;
    }

    /** Every function of the file in {@code version}, with its match in each other version. */
    public Optional<Map<String, Object>> compare(String version, String filename) {
        List<Build> builds = builds(filename);
        Optional<Build> baseline = builds.stream().filter(b -> b.version().equals(version)).findFirst();
        if (baseline.isEmpty()) {
            return Optional.empty();
        }
        Map<Long, List<Fn>> functions = functions(filename);

        // A name used twice in one build can't be matched by name, so leave it out of the lookup.
        Map<Long, Map<String, Fn>> byName = new HashMap<>();
        functions.forEach((exeId, list) -> byName.put(exeId, uniqueNames(list)));

        long baseId = baseline.get().exeId();
        Map<String, Object> result = new LinkedHashMap<>();
        for (Fn base : functions.getOrDefault(baseId, List.of())) {
            boolean unique = byName.get(baseId).containsKey(base.name());
            boolean matchable = unique && !AUTO_NAME.matcher(base.name()).matches();

            Map<String, String> addresses = new LinkedHashMap<>();
            Map<String, Double> similarities = new LinkedHashMap<>();
            Map<String, Map<String, Object>> metrics = new LinkedHashMap<>();
            for (Build build : builds) {
                Fn match;
                double score;
                if (build.exeId() == baseId) {
                    match = base;       // the same file shipped in both versions
                    score = 1.0;
                } else if (matchable) {
                    match = byName.getOrDefault(build.exeId(), Map.of()).get(base.name());
                    score = match == null ? 0 : score(base, match);
                } else {
                    continue;
                }
                if (match == null) {
                    continue;
                }
                addresses.put(build.version(), hex(match.address()));
                similarities.put(build.version(), score);
                match.metrics().forEach((metric, value) ->
                    metrics.computeIfAbsent(metric, k -> new LinkedHashMap<>()).put(build.version(), value));
            }

            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("name", base.name());
            entry.put("category", functionCategory(base.name()));
            entry.put("signature", base.signature());
            entry.put("addresses", addresses);
            entry.put("similarities", similarities);
            entry.putAll(metrics);
            result.put(unique ? base.name() : base.name() + "@" + hex(base.address()), entry);
        }

        Map<String, String> md5s = new LinkedHashMap<>();
        builds.forEach(b -> md5s.put(b.version(), b.md5()));

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("filename", filename);
        response.put("baselineVersion", version);
        response.put("versions", builds.stream().map(Build::version).toList());
        response.put("versionMd5s", md5s);
        response.put("isExe", filename.toLowerCase().endsWith(".exe"));
        response.put("functionCount", result.size());
        response.put("functions", result);
        return Optional.of(response);
    }

    /** The strings and global addresses one function uses. */
    public Optional<Map<String, Object>> details(String version, String filename, long address) {
        Optional<Build> build = builds(filename).stream().filter(b -> b.version().equals(version)).findFirst();
        if (build.isEmpty()) {
            return Optional.empty();
        }
        List<Long> ids = db.queryForList(
            "SELECT id FROM desctable WHERE id_exe = :exe AND addr = :address",
            Map.of("exe", build.get().exeId(), "address", address), Long.class);
        if (ids.isEmpty()) {
            return Optional.empty();
        }
        Map<String, Object> function = Map.of("id", ids.get(0));

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("version", version);
        response.put("address", hex(address));
        response.put("strings", db.queryForList("""
            SELECT DISTINCT s.string_content
            FROM function_string_refs r JOIN string_references s ON s.id = r.string_ref_id
            WHERE r.function_id = :id AND s.string_content IS NOT NULL
            ORDER BY 1
            """, function, String.class));
        response.put("globals", db.queryForList("""
            SELECT DISTINCT data_address FROM data_references
            WHERE function_id = :id AND access_type IN ('read', 'write')
            ORDER BY 1
            """, function, Long.class).stream().map(VersionComparisonService::hex).toList());
        return Optional.of(response);
    }

    /** One build per version. If a version has two files of this name, the first one added is used. */
    private List<Build> builds(String filename) {
        return db.query("""
            SELECT DISTINCT ON (gv.id) gv.version_string, e.id, e.md5
            FROM exetable e
            JOIN binary_versions bv ON bv.executable_id = e.id
            JOIN game_versions gv ON gv.id = bv.game_version
            WHERE e.name_exec = :name
            ORDER BY gv.id, e.id
            """, Map.of("name", filename),
            (rs, i) -> new Build(rs.getString(1), rs.getLong(2), rs.getString(3)));
    }

    private Map<Long, List<Fn>> functions(String filename) {
        Map<Long, List<Fn>> result = new HashMap<>();
        db.query("""
            SELECT d.id, d.id_exe, d.name_func, d.addr,
                   s.signature_text, s.parameter_count, s.return_type, s.calling_convention,
                   a.instruction_count, a.basic_block_count, a.cyclomatic_complexity,
                   a.calls_made, a.calls_received, a.stack_frame_size,
                   COALESCE(r.strings, 0) AS string_count
            FROM exetable e
            JOIN desctable d ON d.id_exe = e.id
            LEFT JOIN function_signatures s ON s.function_id = d.id
            LEFT JOIN function_analysis a ON a.function_id = d.id
            LEFT JOIN (SELECT function_id, COUNT(DISTINCT string_ref_id) AS strings
                       FROM function_string_refs GROUP BY function_id) r ON r.function_id = d.id
            WHERE e.name_exec = :name
            ORDER BY d.id_exe, d.addr
            """, Map.of("name", filename), rs -> {
                Map<String, Object> metrics = new LinkedHashMap<>();
                putCount(metrics, "instruction_counts", rs.getObject("instruction_count"));
                putCount(metrics, "basic_block_counts", rs.getObject("basic_block_count"));
                putCount(metrics, "cyclomatic_complexity", rs.getObject("cyclomatic_complexity"));
                putCount(metrics, "callee_counts", rs.getObject("calls_made"));
                putCount(metrics, "caller_counts", rs.getObject("calls_received"));
                putCount(metrics, "stack_frame_sizes", rs.getObject("stack_frame_size"));
                putCount(metrics, "param_counts", rs.getObject("parameter_count"));
                putCount(metrics, "string_counts", rs.getObject("string_count"));
                result.computeIfAbsent(rs.getLong("id_exe"), k -> new ArrayList<>()).add(new Fn(
                    rs.getLong("id"), Objects.toString(rs.getString("name_func"), "(unnamed)"),
                    rs.getLong("addr"), rs.getString("signature_text"),
                    (Integer) rs.getObject("parameter_count"), rs.getString("return_type"),
                    rs.getString("calling_convention"), metrics));
            });
        return result;
    }

    private static void putCount(Map<String, Object> metrics, String key, Object value) {
        if (value != null) {
            metrics.put(key, value);
        }
    }

    private static Map<String, Fn> uniqueNames(List<Fn> functions) {
        Map<String, Fn> unique = new HashMap<>();
        Set<String> repeated = new HashSet<>();
        for (Fn fn : functions) {
            if (unique.putIfAbsent(fn.name(), fn) != null) {
                repeated.add(fn.name());
            }
        }
        repeated.forEach(unique::remove);
        return unique;
    }

    /** Fixed scores for how much of the signature agrees. The names already match. */
    static double score(Fn a, Fn b) {
        if (a.signature() == null || b.signature() == null) {
            return 0.75;
        }
        if (a.signature().equals(b.signature())) {
            return 0.95;
        }
        boolean params = Objects.equals(a.params(), b.params());
        boolean returns = Objects.equals(a.returnType(), b.returnType());
        boolean convention = Objects.equals(a.convention(), b.convention());
        if (params && returns) {
            return convention ? 0.88 : 0.82;
        }
        if (params) {
            return 0.78;
        }
        return convention ? 0.72 : 0.65;
    }

    private static String hex(long address) {
        return String.format("0x%08X", address);
    }

    private static String fileCategory(String fileName) {
        String name = fileName.toLowerCase();
        if (name.matches("d2(game|common|server|client).*")) return "Game Logic";
        if (name.matches("d2(gdi|gfx|glide|ddraw|direct3d|cmp|vidtst).*")) return "Graphics";
        if (name.matches("d2sound.*")) return "Audio";
        if (name.matches("(d2mcpclient|d2net|d2multi|bnclient).*")) return "Network";
        if (name.matches("(d2launch|diablo|game\\.exe).*")) return "Launcher";
        if (name.matches("storm.*")) return "MPQ";
        if (name.matches("(d2win|d2lang|fog).*")) return "Utility";
        return "Other";
    }

    private static String functionCategory(String functionName) {
        String name = functionName.toLowerCase();
        if (name.contains("exception") || name.contains("__except") || name.contains("_eh")) return "EH";
        if (name.startsWith("__imp_") || name.startsWith("imp_")) return "IMP";
        if (name.startsWith("_") && name.matches(".*(crt|main|malloc|free|printf|scanf|str|mem).*")) return "CRT";
        return "Game";
    }
}

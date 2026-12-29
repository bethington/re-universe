package com.ghidra.controller;

import com.ghidra.service.VersionComparisonService;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/** Read-only API. Nothing here changes the database. */
@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class ApiController {

    private final VersionComparisonService service;

    public ApiController(VersionComparisonService service) {
        this.service = service;
    }

    /** UP only when the database answers. */
    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> health() {
        try {
            service.stats();
            return ResponseEntity.ok(Map.of("status", "UP"));
        } catch (DataAccessException e) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(Map.of("status", "DOWN", "error", "The database is not available"));
        }
    }

    @GetMapping("/stats")
    public Map<String, Object> stats() {
        return service.stats();
    }

    @GetMapping("/versions")
    public List<Map<String, Object>> versions() {
        return service.versions();
    }

    @GetMapping("/binaries")
    public List<Map<String, Object>> binaries(@RequestParam String version) {
        return service.binaries(version);
    }

    /** Example: /api/functions/cross-version/1.13c/D2Common.dll */
    @GetMapping("/functions/cross-version/{version}/{filename}")
    public ResponseEntity<Map<String, Object>> compare(
            @PathVariable String version, @PathVariable String filename) {
        return service.compare(version, filename)
            .map(ResponseEntity::ok)
            .orElseGet(() -> notFound(filename + " " + version + " is not in the database"));
    }

    /** Example: /api/functions/details/1.13c/D2Common.dll/0x6FD51000 */
    @GetMapping("/functions/details/{version}/{filename}/{address}")
    public ResponseEntity<Map<String, Object>> details(
            @PathVariable String version, @PathVariable String filename, @PathVariable String address) {
        long value;
        try {
            value = Long.parseLong(address.replaceFirst("^0[xX]", ""), 16);
        } catch (NumberFormatException e) {
            return ResponseEntity.badRequest().body(Map.of("error", "Address must be hexadecimal"));
        }
        return service.details(version, filename, value)
            .map(ResponseEntity::ok)
            .orElseGet(() -> notFound("No function at " + address + " in " + filename + " " + version));
    }

    private static ResponseEntity<Map<String, Object>> notFound(String message) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", message));
    }
}

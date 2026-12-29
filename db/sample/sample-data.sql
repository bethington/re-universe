-- Made-up data for trying the site without game files. None of it comes from Diablo II.
-- Load it into an empty database only.
BEGIN;

INSERT INTO game_versions (id, version_string, version_family, description) VALUES
    (1000, '1.00',  'Classic', 'Sample data'),
    (1090, '1.09',  'LoD',     'Sample data'),
    (1091, '1.09b', 'LoD',     'Sample data'),
    (1132, '1.13c', 'LoD',     'Sample data');

INSERT INTO exetable (id, md5, name_exec, architecture, game_version, version_family) VALUES
    (1, md5('sample-1.00'),  'Sample.dll', get_or_create_arch_id('x86'), 1000, 'Classic'),
    (2, md5('sample-1.09'),  'Sample.dll', get_or_create_arch_id('x86'), 1090, 'LoD'),
    (3, md5('sample-1.13c'), 'Sample.dll', get_or_create_arch_id('x86'), 1132, 'LoD');

-- 1.09 and 1.09b shipped the same file
INSERT INTO binary_versions (executable_id, game_version, version_family) VALUES
    (1, 1000, 'Classic'), (2, 1090, 'LoD'), (2, 1091, 'LoD'), (3, 1132, 'LoD');

INSERT INTO desctable (id, id_exe, name_func, addr) VALUES
    (101, 1, 'OpenChest',        x'10001000'::int),
    (102, 1, 'RollGold',         x'10001100'::int),
    (103, 1, 'OldOnly',          x'10001200'::int),
    (104, 1, 'FUN_10001300',     x'10001300'::int),
    (105, 1, 'Ordinal_10042',    x'10001500'::int),
    (207, 2, 'Ordinal_10042',    x'10001500'::int),
    (201, 2, 'OpenChest',        x'10001000'::int),
    (202, 2, 'RollGold',         x'10001180'::int),
    (204, 2, 'FUN_10001300',     x'10001300'::int),
    (205, 2, 'Helper',           x'10001400'::int),
    (206, 2, 'Helper',           x'10001440'::int),
    (301, 3, 'OpenChest',        x'10002000'::int),
    (302, 3, 'RollGold',         x'10002100'::int),
    (305, 3, 'Helper',           x'10002400'::int),
    (307, 3, '`scalar_deleting_destructor''', x'10002500'::int);

INSERT INTO function_signatures (function_id, signature_text, parameter_count, return_type, calling_convention) VALUES
    (101, 'int __stdcall OpenChest(int id)',        1, 'int',  '__stdcall'),
    (102, 'int __stdcall RollGold(int level)',      1, 'int',  '__stdcall'),
    (103, 'void __stdcall OldOnly(void)',           0, 'void', '__stdcall'),
    (201, 'int __stdcall OpenChest(int id)',        1, 'int',  '__stdcall'),
    (202, 'int __fastcall RollGold(int level)',     1, 'int',  '__fastcall'),
    (301, 'int __stdcall OpenChest(int id)',        1, 'int',  '__stdcall'),
    (302, 'int __fastcall RollGold(int level, int bonus)', 2, 'int', '__fastcall');

INSERT INTO function_analysis (function_id, executable_id, instruction_count, basic_block_count,
                               cyclomatic_complexity, calls_made, calls_received, stack_frame_size) VALUES
    (101, 1, 40, 6, 3, 2, 5, 16), (102, 1, 22, 3, 2, 1, 2, 8), (103, 1, 9, 1, 1, 0, 1, 0), (104, 1, 15, 2, 1, 0, 1, 4),
    (201, 2, 40, 6, 3, 2, 5, 16), (202, 2, 25, 4, 2, 1, 2, 8), (204, 2, 71, 9, 5, 4, 1, 32), (205, 2, 5, 1, 1, 0, 1, 0), (206, 2, 6, 1, 1, 0, 1, 0),
    (301, 3, 44, 7, 3, 2, 6, 16), (302, 3, 31, 5, 3, 2, 2, 12), (305, 3, 5, 1, 1, 0, 1, 0), (307, 3, 12, 2, 1, 1, 0, 4);

INSERT INTO string_references (id, executable_id, string_address, string_content, string_length) VALUES
    (1, 1, x'10005000'::int, 'chest is locked', 15),
    (2, 3, x'10006000'::int, 'chest is locked', 15),
    (3, 3, x'10006020'::int, 'it''s "trapped"', 14);
INSERT INTO function_string_refs (function_id, string_ref_id) VALUES (101, 1), (301, 2), (301, 3);

INSERT INTO data_references (function_id, data_address, reference_type, access_type) VALUES
    (101, x'10007000'::int, 'READ',        'read'),
    (301, x'10008000'::int, 'WRITE',       'write'),
    (301, x'10009000'::int, 'INDIRECTION', 'access');

SELECT setval('exetable_id_seq', 1000), setval('desctable_id_seq', 1000), setval('string_references_id_seq', 1000);
COMMIT;

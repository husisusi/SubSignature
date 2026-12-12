<?php
/**
 * Reading CSV files for the import (includes/csv_import.php): delimiters, BOM,
 * header names, quoted values, empty lines, row checks, the row limit and
 * files that cannot be used.
 */

require_once __DIR__ . '/../../public_html/includes/csv_import.php';

/** Writes $text to a temporary file and parses it. */
function parseCsvText(string $text, int $max = CSV_MAX_ROWS): array
{
    $path = tempnam(sys_get_temp_dir(), 'csvtest');
    file_put_contents($path, $text);
    try {
        return parseSignatureCsv($path, $max);
    } finally {
        unlink($path);
    }
}

function test_csv_parse_comma_and_quotes(): void
{
    $r = parseCsvText("name,role,email,phone,mobile,custom\n"
        . "Ada Example,Engineer,ada@example.com,+49 30 1234567,+49 170 1234567,Research\n"
        . "\"Bo, Example\",\"Sales \"\"North\"\"\",bo@example.com,+49 30 7654321,,\n"
        . "\n"
        . "Broken,Sales,not-an-address,+49 30 1,,\n");
    assertSame('', $r['error']);
    assertSame(3, count($r['rows']));
    assertSame(2, $r['valid']);
    assertSame('Bo, Example', $r['rows'][1]['name'], 'quoted comma');
    assertSame('Sales "North"', $r['rows'][1]['role'], 'doubled quotes');
    assertSame('Research', $r['rows'][0]['custom']);
    assertSame([1, 2, 4], array_column($r['rows'], 'row'), 'row numbers count the empty line');
    assertFalse($r['rows'][2]['is_valid']);
    assertSame(['A valid email address is required.'], $r['rows'][2]['errors']);
}

function test_csv_parse_semicolon_bom_and_header_case(): void
{
    $r = parseCsvText("\xEF\xBB\xBFName;ROLE;Email;Phone\nCe Example;Lead; Ops;ce@example.com;+49 30 2222222\n"
        . "De Example;\"Lead; Ops\";de@example.com;+49 30 3333333\n");
    assertSame('', $r['error']);
    assertSame('Ce Example', $r['rows'][0]['name'], 'BOM removed from the first header');
    assertSame('de@example.com', $r['rows'][1]['email']);
    assertSame('Lead; Ops', $r['rows'][1]['role'], 'quoted delimiter');
    assertSame('', $r['rows'][1]['mobile'], 'optional columns may be missing');
}

function test_csv_parse_refuses_unusable_files(): void
{
    assertSame('Empty or invalid CSV file.', parseCsvText('')['error']);
    assertSame('Missing required columns: phone', parseCsvText("name,role,email\nA,B,a@example.com\n")['error']);
    assertSame('Missing required columns: name, email, role, phone', parseCsvText("vorname;mail\nA;a@example.com\n")['error']);
    $missing = parseSignatureCsv('/nonexistent/file.csv');
    assertSame('The file could not be read.', $missing['error']);
}

function test_csv_parse_row_limit_and_values(): void
{
    $text = "name,role,email,phone\n";
    for ($i = 0; $i < 5; $i++) {
        $text .= "Row $i,Dev,row$i@example.com,+49 30 100000$i\n";
    }
    $r = parseCsvText($text, 3);
    assertSame(3, count($r['rows']));
    assertSame('Only the first 3 rows are processed per import.', $r['notice']);
    assertSame('', $r['error']);

    // Values are kept as text (escaped later when shown); formulas are not executed anywhere.
    $r = parseCsvText("name,role,email,phone\n<b>Bold</b>,=1+1,x@example.com,+49 30 1\n");
    assertSame('<b>Bold</b>', $r['rows'][0]['name']);
    assertSame('=1+1', $r['rows'][0]['role']);
}

function test_csv_columns_follow_required_fields(): void
{
    [$required, $optional] = csvImportColumns();
    assertSame(['name', 'email', 'role', 'phone'], $required, 'default: job title and phone required');
    assertSame(['mobile', 'custom'], $optional);
}

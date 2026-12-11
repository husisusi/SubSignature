<?php
/**
 * Language files: valid JSON, only strings, and every {placeholder} of the English
 * text is kept in the translation (a missing one would show a raw "{name}").
 */

function test_language_files_are_valid(): void
{
    $files = glob(APP_ROOT . '/lang/*.json') ?: [];
    assertTrue(count($files) >= 18, 'expected at least 18 language files');
    foreach ($files as $file) {
        $data = json_decode((string)file_get_contents($file), true);
        assertTrue(is_array($data), basename($file) . ' is not valid JSON');
        assertTrue(isset($data['@meta']['code'], $data['@meta']['name']), basename($file) . ': @meta missing');
        foreach ($data as $key => $value) {
            if ($key === '@meta') {
                continue;
            }
            assertTrue(is_string($key) && is_string($value), basename($file) . ': non-string entry');
        }
    }
}

function test_translations_keep_placeholders(): void
{
    foreach (glob(APP_ROOT . '/lang/*.json') ?: [] as $file) {
        $data = json_decode((string)file_get_contents($file), true);
        unset($data['@meta']);
        foreach ($data as $key => $value) {
            if ($value === '') {
                continue; // not translated yet: English is shown
            }
            preg_match_all('/\{[a-z_]+\}/', $key, $a);
            preg_match_all('/\{[a-z_]+\}/', $value, $b);
            $want = array_unique($a[0]);
            $have = array_unique($b[0]);
            sort($want);
            sort($have);
            assertSame($want, $have, basename($file) . ': ' . $key);
        }
    }
}

function test_translations_contain_no_markup(): void
{
    foreach (glob(APP_ROOT . '/lang/*.json') ?: [] as $file) {
        $data = json_decode((string)file_get_contents($file), true);
        unset($data['@meta']);
        foreach ($data as $key => $value) {
            assertNotMatches('/<\s*(script|iframe|img|svg)\b|javascript:|\son[a-z]+\s*=/i', $value, basename($file) . ': ' . $key);
        }
    }
}

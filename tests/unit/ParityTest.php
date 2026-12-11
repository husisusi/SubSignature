<?php
/**
 * The live preview in the browser (js/safe-html.js) must apply the "hide when
 * empty" rules exactly like the server (applyTemplateSections). Needs Node.js;
 * skipped with a notice when node is not installed.
 */

function test_browser_and_server_apply_rules_identically(): void
{
    $node = trim((string)shell_exec('command -v node 2>/dev/null'));
    if ($node === '') {
        echo "        (skipped: node not installed)\n";
        return;
    }
    $templates = [
        '{{#PHONE}}Tel: {{PHONE}}<br>{{/PHONE}}{{^PHONE}}no phone{{/PHONE}}',
        '{{#PHONE}}P{{#MOBILE}}+M{{/MOBILE}}{{/PHONE}}',
        '<table><tr data-if-filled="PHONE"><td>{{PHONE}}</td></tr><tr data-if-empty="PHONE MOBILE"><td>none</td></tr></table>',
        '<div data-if-filled="PHONE MOBILE">a</div><p data-if-empty="ROLE">no role</p>',
        '<div data-if-filled="PHONE"><div>a</div><div>b</div></div>c',
        '<img data-if-filled="PHONE" src="a.png">z',
        '<p data-if-filled="PHONE">x<br>y',
        '<p class="a" data-if-filled="ROLE">{{ROLE}}</p>',
        '<p data-if-filled="phone">lower-case key</p>',
    ];
    foreach (listShippedTemplates() as $file) {
        $templates[] = (string)file_get_contents($file);
    }
    $valueSets = [
        ['PHONE' => '1', 'MOBILE' => '2', 'ROLE' => 'r'],
        ['PHONE' => '', 'MOBILE' => '2', 'ROLE' => ''],
        ['PHONE' => '', 'MOBILE' => '', 'ROLE' => ' '],
        ['PHONE' => '1', 'MOBILE' => '', 'ROLE' => 'r'],
    ];
    $cases = [];
    foreach ($templates as $tpl) {
        foreach ($valueSets as $values) {
            $cases[] = ['tpl' => $tpl, 'values' => $values];
        }
    }

    $proc = proc_open([$node, __DIR__ . '/../js/sections.js'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    assertTrue(is_resource($proc), 'cannot start node');
    fwrite($pipes[0], json_encode($cases));
    fclose($pipes[0]);
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($proc);
    assertSame(0, $code, 'node failed: ' . $stderr);
    $browser = json_decode((string)$stdout, true);
    assertTrue(is_array($browser) && count($browser) === count($cases), 'unexpected node output');

    foreach ($cases as $i => $case) {
        assertSame(applyTemplateSections($case['tpl'], $case['values']), $browser[$i],
            'case ' . $i . ' ' . substr($case['tpl'], 0, 50));
    }
}

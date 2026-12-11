<?php
/**
 * "Hide when empty": text sections {{#KEY}}...{{/KEY}} / {{^KEY}}...{{/KEY}} and the
 * element rules data-if-filled / data-if-empty (applyTemplateSections).
 */

function test_sections_filled_and_empty(): void
{
    $tpl = '{{#PHONE}}Tel: {{PHONE}}<br>{{/PHONE}}{{^PHONE}}no phone{{/PHONE}}';
    assertSame('Tel: {{PHONE}}<br>', applyTemplateSections($tpl, ['PHONE' => '+49 1']));
    assertSame('no phone', applyTemplateSections($tpl, ['PHONE' => '']));
}

function test_sections_nested_different_keys(): void
{
    $tpl = '{{#PHONE}}P{{#MOBILE}}+M{{/MOBILE}}{{/PHONE}}';
    assertSame('P+M', applyTemplateSections($tpl, ['PHONE' => '1', 'MOBILE' => '2']));
    assertSame('P', applyTemplateSections($tpl, ['PHONE' => '1', 'MOBILE' => '']));
    assertSame('', applyTemplateSections($tpl, ['PHONE' => '', 'MOBILE' => '2']));
}

function test_whitespace_only_counts_as_empty(): void
{
    assertSame('', applyTemplateSections('{{#PHONE}}x{{/PHONE}}', ['PHONE' => '   ']));
}

function test_element_rule_kept_removes_only_the_attribute(): void
{
    assertSame('<p>x</p>', applyTemplateSections('<p data-if-filled="PHONE">x</p>', ['PHONE' => '1']));
    assertSame('<p class="a">x</p>', applyTemplateSections('<p class="a" data-if-filled="PHONE">x</p>', ['PHONE' => '1']));
}

function test_element_rule_drops_whole_table_row(): void
{
    $tpl = '<table><tr data-if-filled="PHONE"><td>{{PHONE}}</td></tr><tr data-if-empty="PHONE MOBILE"><td>none</td></tr></table>';
    assertSame('<table><tr><td>none</td></tr></table>', applyTemplateSections($tpl, ['PHONE' => '', 'MOBILE' => '']));
    assertSame('<table><tr><td>{{PHONE}}</td></tr></table>', applyTemplateSections($tpl, ['PHONE' => '1', 'MOBILE' => '']));
}

function test_element_rule_several_keys(): void
{
    $tpl = '<div data-if-filled="PHONE MOBILE">a</div>';
    assertSame('<div>a</div>', applyTemplateSections($tpl, ['PHONE' => '', 'MOBILE' => '1']), 'any key filled keeps it');
    assertSame('', applyTemplateSections($tpl, ['PHONE' => '', 'MOBILE' => '']));
    $tpl = '<div data-if-empty="PHONE MOBILE">a</div>';
    assertSame('', applyTemplateSections($tpl, ['PHONE' => '', 'MOBILE' => '1']), 'data-if-empty needs all keys empty');
}

function test_element_rule_counts_nested_same_tags(): void
{
    $tpl = '<div data-if-filled="PHONE"><div>a</div><div>b</div></div>c';
    assertSame('c', applyTemplateSections($tpl, ['PHONE' => '']));
}

function test_element_rule_void_tag_and_missing_end_tag(): void
{
    assertSame('z', applyTemplateSections('<img data-if-filled="PHONE" src="a.png">z', ['PHONE' => '']));
    // Without a matching end tag only the start tag is removed - never more.
    assertSame('x<br>y', applyTemplateSections('<p data-if-filled="PHONE">x<br>y', ['PHONE' => '']));
}

function test_element_rule_ignores_invalid_keys(): void
{
    $tpl = '<p data-if-filled="phone">x</p>';
    assertSame($tpl, applyTemplateSections($tpl, ['PHONE' => '']), 'lower-case key is not a rule');
}

function test_rules_are_fast_on_hostile_input(): void
{
    $tpl = str_repeat('<div data-if-filled="PHONE">', 3000) . 'x' . str_repeat('</div>', 3000);
    $t = microtime(true);
    applyTemplateSections($tpl, ['PHONE' => '']);
    applyTemplateSections(str_repeat('{{#PHONE}}', 5000), ['PHONE' => '']);
    assertTrue(microtime(true) - $t < 5.0, 'took too long');
}

function test_values_cannot_open_or_close_sections(): void
{
    $tpl = '<p>{{NAME}}</p>{{#PHONE}}<p>T {{PHONE}}</p>{{/PHONE}}';
    $out = renderSignatureHtml($tpl, ['name' => 'A {{/PHONE}} {{#ROLE}}', 'phone' => '', 'email' => 'a@example.com']);
    assertSame('<p>A {{/PHONE}} {{#ROLE}}</p>', $out);
}

function test_values_are_escaped(): void
{
    $out = renderSignatureHtml('<p>{{NAME}}</p><p>{{ROLE}}</p>', [
        'name' => '<script>alert(1)</script>',
        'role' => '<img src=x onerror=alert(1)>',
        'email' => 'a@example.com',
    ]);
    assertNotContains('<script', $out);
    assertNotContains('<img', $out);
    assertContains('&lt;script&gt;', $out);
}

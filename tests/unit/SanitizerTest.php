<?php
/**
 * Template HTML sanitiser (sanitizeTemplateHtml) and URL check (templateUrlIsSafe):
 * nothing that can run code survives, normal signature HTML stays untouched.
 */

function test_sanitizer_removes_script_and_active_content(): void
{
    $cases = [
        '<script>alert(1)</script><b>ok</b>'                    => '<b>ok</b>',
        '<p onclick="alert(1)">x</p>'                            => '<p>x</p>',
        '<svg onload="alert(1)"></svg>'                          => '',
        '<iframe srcdoc="<script>alert(1)</script>"></iframe>'   => '',
        '<object data="x"></object><embed src="x">'              => '',
        '<form action="https://evil"><input name=a></form>'      => '',
        '<base href="https://evil/">'                            => '',
    ];
    foreach ($cases as $in => $expected) {
        assertSame($expected, sanitizeTemplateHtml($in), $in);
    }
}

function test_sanitizer_removes_script_urls(): void
{
    $cases = [
        '<a href="javascript:alert(1)">l</a>'          => '<a>l</a>',
        '<a href="jav&#x09;ascript:alert(1)">l</a>'    => '<a>l</a>',   // entity inside the scheme
        '<a href="JaVaScRiPt:alert(1)">l</a>'          => '<a>l</a>',
        '<img src="data:text/html;base64,AAAA">'       => '<img>',
    ];
    foreach ($cases as $in => $expected) {
        assertSame($expected, sanitizeTemplateHtml($in), $in);
    }
}

function test_sanitizer_removes_dangerous_css(): void
{
    assertSame('<div>x</div>', sanitizeTemplateHtml('<div style="background:url(javascript:alert(1))">x</div>'));
    assertSame('<div>x</div>', sanitizeTemplateHtml('<div style="color:red;width:expression(alert(1))">x</div>'));
}

function test_sanitizer_meta_refresh_is_harmless(): void
{
    $out = sanitizeTemplateHtml('<meta http-equiv="refresh" content="0;url=https://evil">');
    assertNotContains('http-equiv', $out);
}

function test_sanitizer_keeps_normal_signature_html(): void
{
    $keep = [
        '<a href="https://example.com" target="_blank">l</a>',
        '<a href="mailto:a@example.com">m</a>',
        '<a href="tel:+49123">t</a>',
        '<img src="data:image/png;base64,AAAA" alt="x">',
        '<div style="color:red">x</div>',
        '<!-- c --><table><tr><td>1</td></tr></table>',
    ];
    foreach ($keep as $html) {
        assertSame($html, sanitizeTemplateHtml($html));
    }
}

function test_sanitizer_is_stable_on_its_own_output(): void
{
    $inputs = ['<p onclick="x">a<script>b</script></p>', '<a href="javascript:x">y</a><div style="color:red">z</div>'];
    foreach (listShippedTemplates() as $file) {
        $inputs[] = (string)file_get_contents($file);
    }
    foreach ($inputs as $html) {
        $once = sanitizeTemplateHtml($html);
        assertSame($once, sanitizeTemplateHtml($once), 'sanitising twice must not change the result');
    }
}

function test_shipped_templates_contain_nothing_active(): void
{
    foreach (listShippedTemplates() as $file) {
        $clean = sanitizeTemplateHtml((string)file_get_contents($file));
        $name = basename($file);
        assertNotMatches('/<script\b/i', $clean, $name);
        assertNotMatches('/\son[a-z]+\s*=/i', $clean, $name);
        assertNotMatches('/javascript\s*:/i', $clean, $name);
    }
}

function test_url_check(): void
{
    $cases = [
        'javascript:x' => false, 'JaVaScRiPt:x' => false, 'vbscript:x' => false,
        'https://a' => true, 'http://a' => true, 'mailto:a' => true, 'tel:1' => true,
        'data:image/png;base64,A' => true, '/img/a.png' => true, '#x' => true,
    ];
    foreach ($cases as $url => $expected) {
        assertSame($expected, templateUrlIsSafe($url), $url);
    }
}

/** Shipped signature templates (public_html/templates/signature_*.html). */
function listShippedTemplates(): array
{
    $files = glob(TEMPLATES_DIR . '/signature_*.html') ?: [];
    sort($files);
    return $files;
}

function test_json_data_block_cannot_be_closed_by_data(): void
{
    // Data handed to the page scripts must not end its <script> block or add markup.
    $value = ['name' => '</script><script>alert(1)</script>', 'q' => "a\"b'c&d<!--"];
    $block = jsonDataBlock('cfg', $value);
    assertSame(1, substr_count(strtolower($block), '</script'), 'only the closing tag of the block itself');
    assertSame(0, preg_match('/<(?!script type="application\/json"|\/script>)/i', $block), 'no other tag');
    assertTrue(strpos($block, '<!--') === false, 'no comment opener');
    $json = preg_replace('/^<script[^>]*>|<\/script>$/', '', $block);
    assertSame($value, json_decode($json, true), 'round trip');
    assertSame('<script type="application/json" id="a&quot;b">null</script>', jsonDataBlock('a"b', null), 'id escaped');
}

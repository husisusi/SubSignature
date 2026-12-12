<?php
/**
 * Design section helpers (includes/template_admin.php): checks for template
 * content and names, image names and where images are used, upload limits.
 */

require_once __DIR__ . '/../../public_html/includes/template_admin.php';

function test_template_content_checks(): void
{
    assertSame('', templateContentError('<div>{{NAME}}</div>'));
    assertSame('Template content is required!', templateContentError("  \n "));
    assertSame('PHP / XML processing instructions are not allowed in templates.', templateContentError('<div><?php echo 1; ?></div>'));
    assertSame('PHP / XML processing instructions are not allowed in templates.', templateContentError('<?xml version="1.0"?><div></div>'));
    assertSame('The template must be UTF-8 encoded.', templateContentError("<div>\xff\xfe</div>"));
    assertSame('Template is too large (max 512 KB).', templateContentError(str_repeat('x', TEMPLATE_MAX_BYTES + 1)));
}

function test_template_file_names(): void
{
    assertSame('signature_modern_blue.html', templateFileNameFor('Modern Blue'));
    assertSame('signature_brand_new.html', templateFileNameFor('Brand New.html'));
    assertSame('signature_pro-2.html', templateFileNameFor('signature_pro-2.html'), 'prefix not doubled');
    assertSame('signature_etc_passwd.html', templateFileNameFor('../../etc/passwd'));
    assertTrue(isValidTemplateName(templateFileNameFor('Ünïcode & Co')), 'always a valid name or refused');
    assertFalse(isValidTemplateName(templateFileNameFor('!!!')), 'nothing left: refused by the caller');
}

function test_library_image_names(): void
{
    foreach (['logo.png', 'Team-Photo_2.JPG', 'banner.webp', 'a.gif', 'b.jpeg'] as $ok) {
        assertTrue(isLibraryImageName($ok), $ok);
    }
    foreach (['', 'logo.svg', '.htaccess', '../index.php', 'img/logo.png', 'x.php', 'x.png.php', '.hidden.png'] as $bad) {
        assertFalse(isLibraryImageName($bad), $bad);
    }
}

function test_library_image_usage(): void
{
    $usage = libraryImageUsage([['filename' => 'linkedin.png'], ['filename' => 'subsig.png'], ['filename' => 'nowhere.png'], ['filename' => 'x.png']]);
    assertTrue(in_array('Pro', $usage['linkedin.png'] ?? [], true) && in_array('Compact', $usage['linkedin.png'] ?? [], true), 'used in two templates');
    assertSame(['Modern'], $usage['subsig.png'] ?? [], 'absolute path /img/ counts');
    assertFalse(isset($usage['nowhere.png']));
    assertFalse(in_array('Modern', $usage['x.png'] ?? [], true), 'x.png is not part of another name');
}

function test_upload_limits(): void
{
    assertSame('512 KB', formatBytes(TEMPLATE_MAX_BYTES));
    assertSame('5 MB', formatBytes(IMAGE_MAX_BYTES));
    assertSame('1.5 MB', formatBytes(1572864));
    assertTrue(uploadLimitBytes(IMAGE_MAX_BYTES) <= IMAGE_MAX_BYTES);
    $php = iniSizeBytes('upload_max_filesize');
    assertTrue($php === 0 || uploadLimitBytes(PHP_INT_MAX) <= $php, 'PHP limit respected');
    $file = ['name' => 'huge.png', 'tmp' => '', 'error' => UPLOAD_ERR_INI_SIZE, 'size' => 0];
    assertSame('huge.png: File is too large (max 5 MB).', uploadErrorText($file, IMAGE_MAX_BYTES));
    $file['error'] = UPLOAD_ERR_PARTIAL;
    assertSame('huge.png: Upload failed (error code 3).', uploadErrorText($file, IMAGE_MAX_BYTES));
    $file['error'] = UPLOAD_ERR_OK;
    $file['tmp'] = __FILE__;
    assertSame('huge.png: Invalid upload source.', uploadErrorText($file, IMAGE_MAX_BYTES), 'only real uploads');
}

<?php
/**
 * Encryption of stored secrets (SMTP / LDAP passwords, Gmail key).
 */

function test_encrypt_decrypt_round_trip(): void
{
    foreach (['geheim', 'Pässwörd mit Ümläüten €', str_repeat('x', 5000), ''] as $plain) {
        $enc = encryptSecret($plain);
        assertSame($plain, decryptSecret($enc));
        if ($plain !== '') {
            assertTrue(isEncryptedSecret($enc), 'marked as encrypted');
            assertNotContains($plain, $enc, 'plain text must not be visible');
        }
    }
}

function test_encryption_is_randomised(): void
{
    assertTrue(encryptSecret('same') !== encryptSecret('same'), 'same input must give different ciphertexts');
}

function test_tampered_ciphertext_is_rejected(): void
{
    $enc = encryptSecret('geheim');
    $cut = strrpos($enc, ':') + 1;               // "enc:v1:" / "enc:v2:" prefix
    $raw = base64_decode(substr($enc, $cut), true);
    assertTrue(is_string($raw) && strlen($raw) > 20, 'unexpected format');
    foreach ([0, intdiv(strlen($raw), 2), strlen($raw) - 1] as $pos) {   // nonce/IV, middle, end
        $bad = $raw;
        $bad[$pos] = chr(ord($bad[$pos]) ^ 0x01);
        assertSame('', decryptSecret(substr($enc, 0, $cut) . base64_encode($bad)), "flipped byte $pos");
    }
    assertSame('', decryptSecret('enc:v1:garbage'));
}

function test_legacy_plain_values_still_readable(): void
{
    assertSame('plainvalue', decryptSecret('plainvalue'));
    assertFalse(isEncryptedSecret('plainvalue'));
}

function test_secret_key_file_is_private(): void
{
    encryptSecret('x'); // creates the key if needed
    assertTrue(is_file(SECRET_KEY_FILE), 'key file exists');
    if (DIRECTORY_SEPARATOR === '/') {
        assertSame('0600', substr(sprintf('%o', fileperms(SECRET_KEY_FILE)), -4));
    }
}

<?php

namespace webgoat;

/**
 * Tests for the WeakAuthenticationCookie lesson.
 *
 * Verifies that:
 *  1. The cookie-encoding function produces HMAC-SHA256 output (unpredictable,
 *     non-reversible) rather than the old trivially-reversible Caesar cipher.
 *  2. The comparison uses constant-time semantics (hash_equals compatible values).
 *  3. Arbitrary user-supplied strings do NOT accidentally match a valid token.
 *
 * Because WeakAuthenticationCookie::encode() is a private method, tests use
 * PHP's ReflectionMethod to call it directly without modifying production code.
 */
class WeakAuthenticationCookieTest extends \JTest
{
    /** @var \ReflectionMethod */
    private $encodeMethod;

    /** @var WeakAuthenticationCookie */
    private $instance;

    /**
     * Set up a reflected handle to the private encode() method before each test.
     */
    public function setUp()
    {
        // We cannot instantiate WeakAuthenticationCookie directly because its
        // constructor calls parent (BaseLesson / JModel) which may require a
        // live framework.  Create an anonymous stub instead so we can invoke
        // encode() in isolation.
        $this->instance = $this->getMockBuilder('webgoat\WeakAuthenticationCookie')
            ->disableOriginalConstructor()
            ->getMockForAbstractClass();

        $this->encodeMethod = new \ReflectionMethod(
            'webgoat\WeakAuthenticationCookie',
            'encode'
        );
        $this->encodeMethod->setAccessible(true);
    }

    // -----------------------------------------------------------------------
    // Helper
    // -----------------------------------------------------------------------

    /**
     * Invoke the private encode() method on the lesson instance.
     *
     * @param string $input
     * @return string
     */
    private function callEncode($input)
    {
        return $this->encodeMethod->invoke($this->instance, $input);
    }

    // -----------------------------------------------------------------------
    // Token format
    // -----------------------------------------------------------------------

    /**
     * encode() must return a 64-character lowercase hex string (SHA-256 HMAC).
     */
    public function testEncodeReturnsHexString()
    {
        $token = $this->callEncode(WeakAuthenticationCookie::USERNAME1 . WeakAuthenticationCookie::SALT);
        $this->assertRegExp('/^[0-9a-f]{64}$/', $token,
            'encode() must return a 64-char hex HMAC-SHA256 token');
    }

    /**
     * The old Caesar-cipher produced a string of the same byte-length as the
     * input (i.e. 12 characters for "webgoat12345").  The new HMAC-SHA256 token
     * must be exactly 64 hex characters, ensuring the old algorithm is gone.
     */
    public function testTokenLengthIs64NotInputLength()
    {
        $input = WeakAuthenticationCookie::USERNAME1 . WeakAuthenticationCookie::SALT;
        $token = $this->callEncode($input);
        $this->assertNotEquals(strlen($input), strlen($token),
            'Token length must NOT equal input length (old Caesar-cipher residue)');
        $this->assertEquals(64, strlen($token),
            'HMAC-SHA256 hex output must be exactly 64 characters');
    }

    // -----------------------------------------------------------------------
    // Old Caesar-cipher encoding must be gone
    // -----------------------------------------------------------------------

    /**
     * The old encode() incremented each byte by 1 and reversed the string.
     * The new encode() must produce a completely different output for the same
     * inputs, confirming the vulnerable algorithm has been replaced.
     */
    public function testOldCaesarCipherEncodingIsNotUsed()
    {
        // Manually reproduce what the old Caesar cipher would have returned for
        // "webgoat12345" so we can assert the new code does NOT return it.
        $input = WeakAuthenticationCookie::USERNAME1 . WeakAuthenticationCookie::SALT;
        $oldEncoded = '';
        for ($i = 0; $i < strlen($input); $i++) {
            $oldEncoded .= chr(ord($input[$i]) + 1);
        }
        $oldEncoded = strrev($oldEncoded);

        $newToken = $this->callEncode($input);
        $this->assertNotEquals($oldEncoded, $newToken,
            'The Caesar-cipher encoding must have been replaced — tokens must differ');
    }

    /**
     * Same test for USERNAME2 ("owasp12345").
     */
    public function testOldCaesarCipherNotUsedForUsername2()
    {
        $input = WeakAuthenticationCookie::USERNAME2 . WeakAuthenticationCookie::SALT;
        $oldEncoded = '';
        for ($i = 0; $i < strlen($input); $i++) {
            $oldEncoded .= chr(ord($input[$i]) + 1);
        }
        $oldEncoded = strrev($oldEncoded);

        $newToken = $this->callEncode($input);
        $this->assertNotEquals($oldEncoded, $newToken,
            'The Caesar-cipher encoding must have been replaced for USERNAME2');
    }

    /**
     * Same test for USERNAME3 ("alice12345") — the "guess the cookie" target.
     */
    public function testOldCaesarCipherNotUsedForUsername3()
    {
        $input = WeakAuthenticationCookie::USERNAME3 . WeakAuthenticationCookie::SALT;
        $oldEncoded = '';
        for ($i = 0; $i < strlen($input); $i++) {
            $oldEncoded .= chr(ord($input[$i]) + 1);
        }
        $oldEncoded = strrev($oldEncoded);

        $newToken = $this->callEncode($input);
        $this->assertNotEquals($oldEncoded, $newToken,
            'The Caesar-cipher encoding must have been replaced for USERNAME3');
    }

    // -----------------------------------------------------------------------
    // HMAC determinism and correctness
    // -----------------------------------------------------------------------

    /**
     * Two calls with the same input must return the same token (HMAC is
     * deterministic), so legitimate cookies can be verified.
     */
    public function testEncodingIsDeterministic()
    {
        $input = WeakAuthenticationCookie::USERNAME1 . WeakAuthenticationCookie::SALT;
        $this->assertEquals(
            $this->callEncode($input),
            $this->callEncode($input),
            'encode() must be deterministic for the same input'
        );
    }

    /**
     * Different inputs must produce different tokens (collision resistance).
     */
    public function testDifferentInputsProduceDifferentTokens()
    {
        $token1 = $this->callEncode(WeakAuthenticationCookie::USERNAME1 . WeakAuthenticationCookie::SALT);
        $token2 = $this->callEncode(WeakAuthenticationCookie::USERNAME2 . WeakAuthenticationCookie::SALT);
        $token3 = $this->callEncode(WeakAuthenticationCookie::USERNAME3 . WeakAuthenticationCookie::SALT);

        $this->assertNotEquals($token1, $token2, 'TOKEN for user1 must differ from user2');
        $this->assertNotEquals($token1, $token3, 'TOKEN for user1 must differ from user3');
        $this->assertNotEquals($token2, $token3, 'TOKEN for user2 must differ from user3');
    }

    /**
     * encode() output for "alice12345" must equal the PHP reference HMAC so we
     * can confirm the algorithm is genuinely hash_hmac('sha256', …).
     */
    public function testEncodeMatchesPhpReferenceHmac()
    {
        $input  = WeakAuthenticationCookie::USERNAME3 . WeakAuthenticationCookie::SALT;
        $expected = hash_hmac('sha256', $input, WeakAuthenticationCookie::HMAC_SECRET);
        $actual   = $this->callEncode($input);
        $this->assertEquals($expected, $actual,
            'encode() must return hash_hmac(sha256, input, HMAC_SECRET)');
    }

    // -----------------------------------------------------------------------
    // Constant-time comparison safety
    // -----------------------------------------------------------------------

    /**
     * The expected token for USERNAME1 must pass hash_equals() when supplied the
     * same token produced by encode(), confirming the comparison will work with
     * the constant-time function used in start().
     */
    public function testTokenIsCompatibleWithHashEquals()
    {
        $input    = WeakAuthenticationCookie::USERNAME1 . WeakAuthenticationCookie::SALT;
        $expected = $this->callEncode($input);
        $actual   = $this->callEncode($input);
        $this->assertTrue(hash_equals($expected, $actual),
            'hash_equals() must return true for matching tokens');
    }

    /**
     * Arbitrary user-controlled strings must NOT match a valid token via
     * hash_equals(), preventing cookie forgery.
     */
    public function testArbitraryStringDoesNotMatchValidToken()
    {
        $validToken = $this->callEncode(WeakAuthenticationCookie::USERNAME3 . WeakAuthenticationCookie::SALT);

        $forgeryAttempts = array(
            WeakAuthenticationCookie::USERNAME3 . WeakAuthenticationCookie::SALT,  // raw plaintext
            'alice12345',
            '1',
            str_repeat('a', 64),   // 64 chars of 'a' (same length as real token)
            '',
        );

        foreach ($forgeryAttempts as $forgery) {
            $this->assertFalse(
                hash_equals($validToken, $forgery),
                "Forgery attempt '$forgery' must not equal the valid HMAC token"
            );
        }
    }

    /**
     * The token length must be the same for all valid users so that hash_equals()
     * always performs a constant-time comparison (mismatched lengths short-circuit
     * in PHP's hash_equals and return false immediately, which is still safe, but
     * consistent lengths are a best-practice signal).
     */
    public function testAllUserTokensHaveEqualLength()
    {
        $t1 = $this->callEncode(WeakAuthenticationCookie::USERNAME1 . WeakAuthenticationCookie::SALT);
        $t2 = $this->callEncode(WeakAuthenticationCookie::USERNAME2 . WeakAuthenticationCookie::SALT);
        $t3 = $this->callEncode(WeakAuthenticationCookie::USERNAME3 . WeakAuthenticationCookie::SALT);

        $this->assertEquals(strlen($t1), strlen($t2), 'All HMAC tokens must have the same length');
        $this->assertEquals(strlen($t1), strlen($t3), 'All HMAC tokens must have the same length');
    }
}

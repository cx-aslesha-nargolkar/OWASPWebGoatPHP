<?php

/**
 * Copyright (c) 2014 Shivam Dixit <shivamd001@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2,
 * or (at your option) any later version, as published by the Free
 * Software Foundation
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details
 *
 * You should have received a copy of the GNU General Public
 * License along with this program; if not, write to the
 * Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 */

namespace webgoat;

/**
 * Main logic of the lesson
 *
 * Lesson Name: Weak Authentication Cookie
 */
class WeakAuthenticationCookie extends BaseLesson
{
    const AUTH_COOKIE = "AuthCookie";
    const USERNAME1 = "webgoat";
    const USERNAME2 = "owasp";
    const USERNAME3 = "alice";
    const SALT = "12345";

    /**
     * HMAC secret key used to sign authentication cookies.
     * In production this MUST come from an environment variable or
     * a secrets store — never be hard-coded.  The constant is kept
     * here only because this is an educational challenge application
     * with no external configuration infrastructure.
     */
    const HMAC_SECRET = "wac_hmac_secret_key_change_in_production";

    /**
     * Get title of the lesson
     *
     * @return string Returns the title
     */
    public function getTitle()
    {
        return "Weak Authentication Cookie";
    }

    /**
     * Get category of the lesson
     *
     * @return string Returns the lesson category
     */
    public function getCategory()
    {
        return "Session Management Flaws";   //See category.php for list of all the categories
    }

    /**
     * Starting point of the lesson
     */
    public function start()
    {
        $this->hints = array(
            'The server authenticates the user using a cookie, if you send the right cookie.',
            'Is the AuthCookie value guessable knowing the username and password?'
        );

        $this->htmlContent .= file_get_contents(__DIR__."/content.html");

        // If a form is submitted
        if (isset($_POST['submit'])) {
            if ($_POST['username'] == self::USERNAME1 && $_POST['password'] == self::USERNAME1) {
                setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
                $this->showWelcomeMessage($_POST['username']);
            } elseif ($_POST['username'] == self::USERNAME2 && $_POST['password'] == self::USERNAME2) {
                setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME2.self::SALT));
                $this->showWelcomeMessage($_POST['username']);
            } else {
                $this->addErrorMessage("Invalid login credentials.");
            }
        }

        // If logout is clicked
        if (isset($_POST['logout'])) {
            setcookie(self::AUTH_COOKIE, "", time() - 3600);
            unset($_COOKIE[self::AUTH_COOKIE]);
        }

        // If cookie already exists, verify it using constant-time comparison
        // (hash_equals) to prevent timing-based oracle attacks.
        if (isset($_COOKIE[self::AUTH_COOKIE])) {
            $cookieValue = $_COOKIE[self::AUTH_COOKIE];

            if (hash_equals($this->encode(self::USERNAME1.self::SALT), $cookieValue)) {
                $this->showWelcomeMessage(self::USERNAME1);
            } elseif (hash_equals($this->encode(self::USERNAME2.self::SALT), $cookieValue)) {
                $this->showWelcomeMessage(self::USERNAME2);
            } elseif (hash_equals($this->encode(self::USERNAME3.self::SALT), $cookieValue)) {
                // If the cookie is correctly guessed
                $this->showWelcomeMessage(self::USERNAME3);
                $this->setCompleted(true);
            }
        }
    }

    /**
     * Function to remove the HTML form from
     * the variable $htmlContent
     */
    private function removeHTMLForm()
    {
        $this->htmlContent = substr($this->htmlContent, 0, strpos($this->htmlContent, "<!--LoginForm"));
    }

    /**
     * Function to show welcome message if the
     * user is logged in
     */
    private function showWelcomeMessage($name)
    {
        $this->removeHTMLForm();
        $this->htmlContent .= "<h4>Welcome $name! You have been logged in.</h4><br>
        <form method='POST'><input type='submit' name='logout' value='Logout' class='btn btn-default'></form>";
    }

    /**
     * Generate a cryptographically secure HMAC-SHA256 cookie token.
     *
     * Replaces the original Caesar-cipher encoding which was trivially
     * reversible and made cookie values guessable (CWE-287).
     * hash_hmac() with SHA-256 produces an unpredictable token that
     * cannot be forged without knowledge of HMAC_SECRET.
     *
     * @param string $string The data to sign (e.g. username + salt)
     *
     * @return string Hex-encoded HMAC-SHA256 token
     */
    private function encode($string)
    {
        return hash_hmac('sha256', $string, self::HMAC_SECRET);
    }

    /**
     * Reset the lesson
     */
    public function reset()
    {
        $this->setCompleted(false);
        return true;
    }
}

<?php

/**
 * Tests for the file upload form widget (extension allowlist)
 */
class UploadTest extends JTest
{
    private $savedFiles;

    protected function setUp(): void
    {
        $this->savedFiles = isset($_FILES) ? $_FILES : array();
    }

    protected function tearDown(): void
    {
        $_FILES = $this->savedFiles;
    }

    /**
     * Build a widget without running the name-parsing constructor
     */
    private function makeWidget()
    {
        $ref = new ReflectionClass('jFormUpload');
        $widget = $ref->newInstanceWithoutConstructor();
        $prop = new ReflectionProperty('jWidget', 'm_name');
        $prop->setAccessible(true);
        $prop->setValue($widget, 'uploadField');
        return $widget;
    }

    private function fakeUpload($name)
    {
        $_FILES['uploadField'] = array(
            'name' => $name,
            'tmp_name' => '/tmp/nonexistent_upload',
            'size' => 10,
            'error' => 0,
        );
    }

    public function testPhpClientFileNameRejected()
    {
        $widget = $this->makeWidget();
        $this->fakeUpload('shell.php');
        $this->assertSame(UPLOAD_ERR_EXTENSION, $widget->Put('/tmp/dest.txt'));
    }

    public function testPhpDestinationRejected()
    {
        $widget = $this->makeWidget();
        $this->fakeUpload('photo.jpg');
        $this->assertSame(UPLOAD_ERR_EXTENSION, $widget->Put('/tmp/dest.php'));
    }

    public function testCaseInsensitiveAndAlternateExtensionsRejected()
    {
        $widget = $this->makeWidget();
        foreach (array('a.PHP', 'a.phtml', 'a.php5', 'a.jpg.php', 'noextension') as $name) {
            $this->fakeUpload($name);
            $this->assertSame(UPLOAD_ERR_EXTENSION, $widget->Put('/tmp/dest.jpg'), $name);
        }
    }

    public function testAllowedExtensionPassesCheck()
    {
        $widget = $this->makeWidget();
        $this->fakeUpload('photo.JPG');
        // Passes the allowlist; move_uploaded_file fails (not a real HTTP upload) and returns false
        $this->assertFalse($widget->Put('/tmp/dest.jpg'));
    }
}

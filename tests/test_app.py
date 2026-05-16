import io
import json
import os
import shutil
import tempfile
import unittest


class TamperDetectionTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="crypto-project-test-")

        import app as app_module

        self.app_module = app_module
        self.original_base_dir = app_module.BASE_DIR
        self.original_data_dir = app_module.DATA_DIR
        self.original_upload_folder = app_module.UPLOAD_FOLDER
        self.original_sign_folder = app_module.SIGN_FOLDER
        self.original_key_folder = app_module.KEY_FOLDER
        self.original_log_dir = app_module.LOG_DIR
        self.original_config_dir = app_module.CONFIG_DIR
        self.original_users_path = app_module.USERS_PATH
        self.original_logs_path = app_module.LOGS_PATH
        self.original_debug_log_path = app_module.DEBUG_LOG_PATH
        self.original_users = dict(app_module.users)

        app_module.BASE_DIR = self.temp_dir
        app_module.DATA_DIR = os.path.join(self.temp_dir, "data")
        app_module.UPLOAD_FOLDER = os.path.join(app_module.DATA_DIR, "uploads")
        app_module.SIGN_FOLDER = os.path.join(app_module.DATA_DIR, "signatures")
        app_module.KEY_FOLDER = os.path.join(app_module.DATA_DIR, "keys")
        app_module.LOG_DIR = os.path.join(app_module.DATA_DIR, "logs")
        app_module.CONFIG_DIR = os.path.join(app_module.DATA_DIR, "config")
        app_module.USERS_PATH = os.path.join(app_module.CONFIG_DIR, "users.json")
        app_module.LOGS_PATH = os.path.join(app_module.LOG_DIR, "app.log")
        app_module.DEBUG_LOG_PATH = os.path.join(app_module.LOG_DIR, "debug.log")

        app_module.ensure_directories()

        with open(app_module.USERS_PATH, "w", encoding="utf-8") as f:
            json.dump({"admin": "admin_public.pem", "usera": "usera_public.pem", "userb": "userb_public.pem"}, f)

        app_module.users = app_module.load_users()
        app_module.generate_keys()
        app_module.app.config["TESTING"] = True
        self.client = app_module.app.test_client()

    def tearDown(self):
        self.app_module.BASE_DIR = self.original_base_dir
        self.app_module.DATA_DIR = self.original_data_dir
        self.app_module.UPLOAD_FOLDER = self.original_upload_folder
        self.app_module.SIGN_FOLDER = self.original_sign_folder
        self.app_module.KEY_FOLDER = self.original_key_folder
        self.app_module.LOG_DIR = self.original_log_dir
        self.app_module.CONFIG_DIR = self.original_config_dir
        self.app_module.USERS_PATH = self.original_users_path
        self.app_module.LOGS_PATH = self.original_logs_path
        self.app_module.DEBUG_LOG_PATH = self.original_debug_log_path
        self.app_module.users = self.original_users
        shutil.rmtree(self.temp_dir)

    def _post_file(self, action, user, filename, content, allowed_verifier=""):
        data = {
            "action": action,
            "user": user,
            "allowed_verifier": allowed_verifier,
            "file": (io.BytesIO(content), filename),
        }
        return self.client.post("/", data=data, content_type="multipart/form-data")

    def test_verify_reports_attack_after_stored_file_is_tampered(self):
        filename = "report.txt"
        original_content = b"original signed content"

        sign_response = self._post_file("sign", "usera", filename, original_content, allowed_verifier="userb")
        self.assertIn(b"File signed.", sign_response.data)

        tamper_response = self._post_file("tamper", "admin", filename, b"irrelevant replacement upload")
        self.assertIn(b"File Tampered!", tamper_response.data)

        verify_response = self._post_file("verify", "userb", filename, original_content)
        self.assertIn(b"Attack detected (tampering or wrong key).", verify_response.data)
        self.assertNotIn(b"Verified. File is authentic.", verify_response.data)


if __name__ == "__main__":
    unittest.main()

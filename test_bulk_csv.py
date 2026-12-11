import csv
import io
import unittest

from app import create_app


class BulkCsvTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "RATELIMIT_ENABLED": False,
                "SECRET_KEY": "test-secret",
            }
        )
        self.client = self.app.test_client()

    def upload(self, contents):
        return self.client.post(
            "/bulk-check",
            data={"file": (io.BytesIO(contents), "urls.csv")},
            content_type="multipart/form-data",
        )

    def test_downloads_results_and_keeps_invalid_urls(self):
        response = self.upload(b"url,notes\nhttps://www.google.com,known\nnot a url,bad\n")

        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment", response.headers["Content-Disposition"])
        rows = list(csv.DictReader(io.StringIO(response.data.decode("utf-8-sig"))))
        self.assertEqual([row["Verdict"] for row in rows], ["Safe", "Error"])
        self.assertEqual(rows[1]["Score"], "")
        self.assertIn("spaces are not allowed", rows[1]["Reasons"])

    def test_rejects_csv_without_url_column(self):
        response = self.upload(b"website\nhttps://example.com\n")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"CSV must include a column named &#39;url&#39;.", response.data)

    def test_rejects_more_than_500_urls(self):
        contents = "url\n" + "".join(f"https://example{i}.com\n" for i in range(501))
        response = self.upload(contents.encode("utf-8"))

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"at most 500 URLs", response.data)


if __name__ == "__main__":
    unittest.main()

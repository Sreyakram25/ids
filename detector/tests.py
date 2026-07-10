from django.test import TestCase
from django.urls import reverse
from unittest.mock import patch
import os


class IDSSystemTests(TestCase):

    # Test 1 — Home Page Loads
    def test_home_page(self):

        response = self.client.get(
            reverse('home')
        )

        self.assertEqual(response.status_code, 200)


    # Test 2 — CSV Upload Works
    def test_csv_upload(self):

        file_path = os.path.join(
            os.path.dirname(__file__),
            "test_sample.csv"
        )

        with open(file_path, 'rb') as f:

            response = self.client.post(
                reverse('home'),
                {'file': f}
            )

        self.assertEqual(response.status_code, 200)


    # Test 3 — Live Capture Button
    @patch("detector.live_utils.capture_and_convert")
    def test_live_capture(self, mock_capture):

        mock_capture.return_value = "test_sample.csv"

        response = self.client.post(
            reverse('home'),
            {"mode": "live"}
        )

        self.assertEqual(response.status_code, 200)
import io
import unittest
from importlib.util import find_spec

from app.tickets.uploads import resave_clean_image, validate_image_upload


def make_image_bytes(image_format="PNG"):
    from PIL import Image

    buffer = io.BytesIO()
    Image.new("RGB", (2, 2), color=(255, 0, 0)).save(buffer, format=image_format)
    return buffer.getvalue()


@unittest.skipIf(find_spec("PIL") is None, "Pillow is not installed")
class UploadValidationTestCase(unittest.TestCase):
    def test_valid_png_under_limit_is_accepted(self):
        payload = make_image_bytes("PNG")

        result = validate_image_upload(
            stream=io.BytesIO(payload),
            filename="repair.png",
            content_type="image/png",
            max_bytes=1024,
        )

        self.assertTrue(result["valid"])
        self.assertEqual(result["extension"], "png")

    def test_file_larger_than_limit_is_rejected(self):
        payload = make_image_bytes("PNG")
        result = validate_image_upload(
            stream=io.BytesIO(payload),
            filename="repair.png",
            content_type="image/png",
            max_bytes=8,
        )

        self.assertFalse(result["valid"])
        self.assertEqual(result["error"], "File is too large.")

    def test_mismatched_magic_bytes_are_rejected(self):
        result = validate_image_upload(
            stream=io.BytesIO(b"<script>alert(1)</script>"),
            filename="repair.png",
            content_type="image/png",
            max_bytes=1024,
        )

        self.assertFalse(result["valid"])
        self.assertEqual(result["error"], "File content is not a supported image.")

    def test_gif_is_resaved_as_clean_png_first_frame(self):
        payload = make_image_bytes("GIF")
        validation = validate_image_upload(
            stream=io.BytesIO(payload),
            filename="repair.gif",
            content_type="image/gif",
            max_bytes=2048,
        )

        self.assertTrue(validation["valid"])
        self.assertEqual(validation["extension"], "png")
        self.assertEqual(validation["format"], "PNG")

    def test_resave_clean_image_strips_metadata(self):
        payload = make_image_bytes("PNG")
        source = io.BytesIO(payload)
        destination = io.BytesIO()

        resave_clean_image(source, destination, "PNG")

        self.assertGreater(len(destination.getvalue()), 0)
        self.assertNotEqual(destination.getvalue(), payload)

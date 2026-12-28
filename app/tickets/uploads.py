IMAGE_SIGNATURES = {
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "gif": (b"GIF87a", b"GIF89a"),
    "webp": (b"RIFF",),
}
OUTPUT_FORMATS = {
    "png": ("PNG", "png", "image/png"),
    "jpg": ("JPEG", "jpg", "image/jpeg"),
    "jpeg": ("JPEG", "jpg", "image/jpeg"),
    "webp": ("WEBP", "webp", "image/webp"),
    "gif": ("PNG", "png", "image/png"),
}

IMAGE_MIME_TYPES = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
}


def validate_image_upload(stream, filename, content_type, max_bytes):
    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if extension not in IMAGE_SIGNATURES:
        return {"valid": False, "error": "Unsupported image type."}

    if content_type != IMAGE_MIME_TYPES[extension]:
        return {"valid": False, "error": "Image MIME type does not match extension."}

    current_position = stream.tell()
    payload = stream.read(max_bytes + 1)
    stream.seek(current_position)

    if len(payload) > max_bytes:
        return {"valid": False, "error": "File is too large."}

    if not any(payload.startswith(signature) for signature in IMAGE_SIGNATURES[extension]):
        return {"valid": False, "error": "File content is not a supported image."}

    if extension == "webp" and b"WEBP" not in payload[:16]:
        return {"valid": False, "error": "File content is not a supported image."}

    try:
        from PIL import Image

        current_position = stream.tell()
        with Image.open(stream) as image:
            image.verify()
        stream.seek(current_position)
        with Image.open(stream) as image:
            image.load()
            if extension == "gif" and getattr(image, "is_animated", False):
                image.seek(0)
            output_format, output_extension, output_mime = OUTPUT_FORMATS[extension]
            image = image.convert("RGB") if output_format in {"JPEG", "WEBP"} else image.convert("RGBA")
        stream.seek(current_position)
    except ImportError:
        return {"valid": False, "error": "Image processing library is not available."}
    except Exception:
        stream.seek(current_position)
        return {"valid": False, "error": "File content is not a valid image."}

    return {
        "valid": True,
        "extension": output_extension,
        "format": output_format,
        "mime_type": output_mime,
        "error": None,
    }


def resave_clean_image(stream, destination, output_format):
    from PIL import Image

    stream.seek(0)
    with Image.open(stream) as image:
        if getattr(image, "is_animated", False):
            image.seek(0)
        image.load()
        cleaned = image.convert("RGB") if output_format in {"JPEG", "WEBP"} else image.convert("RGBA")
        save_kwargs = {}
        if output_format == "JPEG":
            save_kwargs["quality"] = 90
            save_kwargs["optimize"] = True
        cleaned.save(destination, format=output_format, **save_kwargs)
    stream.seek(0)

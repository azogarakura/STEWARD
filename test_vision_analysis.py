"""VISION-1 acceptance tests for bounded, consented image analysis."""

import base64
import io
import struct
import threading
import unittest
import hashlib
from unittest import mock

from PIL import Image

from agents.rag_agent import RAGAgent


def _png(size=(2, 2), exif=None):
    output = io.BytesIO()
    Image.new("RGB", size, (10, 20, 30)).save(output, format="PNG", exif=exif)
    return output.getvalue()


def _jpeg(size=(2, 2), exif=None):
    output = io.BytesIO()
    image = Image.new("RGB", size, (10, 20, 30))
    image.save(output, format="JPEG", exif=exif.tobytes() if exif is not None else b"")
    return output.getvalue()


class ImageAdmissionTests(unittest.TestCase):
    def test_png_and_jpeg_are_accepted(self):
        self.assertEqual("image/png", RAGAgent.prepare_image(_png())["mime_type"])
        self.assertEqual("image/jpeg", RAGAgent.prepare_image(_jpeg())["mime_type"])

    def test_other_formats_are_refused(self):
        for image_format in ("GIF", "TIFF", "BMP"):
            output = io.BytesIO()
            Image.new("RGB", (2, 2)).save(output, format=image_format)
            with self.assertRaises(ValueError):
                RAGAgent.prepare_image(output.getvalue())
        with self.assertRaisesRegex(ValueError, "could not be verified"):
            RAGAgent.prepare_image(b"<svg xmlns='http://www.w3.org/2000/svg'/>")

    def test_size_limit_passes_and_limit_plus_one_is_refused(self):
        image = _png()
        with mock.patch.object(RAGAgent, "MAX_IMAGE_BYTES", len(image)):
            self.assertIn("bytes", RAGAgent.prepare_image(image))
        with mock.patch.object(RAGAgent, "MAX_IMAGE_BYTES", len(image) - 1):
            with self.assertRaisesRegex(ValueError, "8 MiB"):
                RAGAgent.prepare_image(image)

    def test_dimension_limit_passes_and_limit_plus_one_is_refused(self):
        with mock.patch.object(RAGAgent, "MAX_IMAGE_DIMENSION", 2):
            RAGAgent.prepare_image(_png(size=(2, 2)))
            with self.assertRaisesRegex(ValueError, "4096px"):
                RAGAgent.prepare_image(_png(size=(3, 2)))

    def test_transparent_pixels_are_composited_over_white(self):
        output = io.BytesIO()
        Image.new("RGBA", (1, 1), (0, 0, 0, 0)).save(output, format="PNG")
        prepared = RAGAgent.prepare_image(output.getvalue())
        with Image.open(io.BytesIO(prepared["bytes"])) as image:
            self.assertEqual("RGB", image.mode)
            self.assertEqual((255, 255, 255), image.getpixel((0, 0)))

    def test_seeded_gps_exif_is_absent_from_outbound_bytes(self):
        header = b"II" + struct.pack("<HI", 42, 8)
        ifd0 = (
            struct.pack("<H", 1)
            + struct.pack("<HHI4s", 34853, 4, 1, b"\x1a\0\0\0")
            + struct.pack("<I", 0)
        )
        gps = (
            struct.pack("<H", 3)
            + struct.pack("<HHI4s", 1, 1, 4, b"2\x030\0\0")
            + struct.pack("<HHII", 2, 5, 3, 70)
            + struct.pack("<HHII", 3, 5, 3, 94)
            + struct.pack("<I", 0)
        )
        gps_exif = (
            header + ifd0 + gps
            + struct.pack("<IIIIII", 51, 1, 1, 2, 0, 1)
            + struct.pack("<IIIIII", 1, 2, 0, 3, 0, 1)
        )
        seeded = _png(exif=gps_exif)
        with Image.open(io.BytesIO(seeded)) as image:
            self.assertEqual(26, image.getexif().get(34853))
        prepared = RAGAgent.prepare_image(seeded)
        with Image.open(io.BytesIO(prepared["bytes"])) as image:
            self.assertFalse(image.getexif())
        self.assertNotIn(b"Exif", prepared["bytes"])


class ImageAnalysisTests(unittest.TestCase):
    @staticmethod
    def _consent(image_bytes, provider_name="Named"):
        return {
            "image_sha256": hashlib.sha256(image_bytes).hexdigest(),
            "provider_name": provider_name,
        }

    def test_consent_refusal_sends_zero_provider_requests(self):
        api = mock.Mock()
        for consent in (False, True):
            with self.assertRaisesRegex(ValueError, "consent"):
                RAGAgent.analyze_image(api, _png(), "describe", "Named", consent)
        api.route_request.assert_not_called()

    def test_extra_consent_key_refuses_before_provider_request(self):
        api = mock.Mock()
        image = _png()
        consent = self._consent(image)
        consent["extra"] = "not allowed"
        with self.assertRaisesRegex(ValueError, "consent"):
            RAGAgent.analyze_image(api, image, "describe", "Named", consent)
        api.route_request.assert_not_called()

    def test_digest_mismatch_refuses_before_provider_request(self):
        api = mock.Mock()
        image = _png()
        consent = self._consent(image)
        consent["image_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "selected image"):
            RAGAgent.analyze_image(api, image, "describe", "Named", consent)
        api.route_request.assert_not_called()

    def test_provider_mismatch_refuses_before_provider_request(self):
        api = mock.Mock()
        image = _png()
        with self.assertRaisesRegex(ValueError, "named provider"):
            RAGAgent.analyze_image(
                api, image, "describe", "Named", self._consent(image, "Other")
            )
        api.route_request.assert_not_called()

    def test_analysis_uses_multimodal_shape_and_exact_named_provider(self):
        api = mock.Mock()
        api.route_request.return_value = {
            "choices": [{"message": {"content": "A blue rectangle."}}]
        }
        image = _png()
        answer = RAGAgent.analyze_image(
            api, image, "describe", "Named", self._consent(image)
        )
        self.assertEqual("A blue rectangle.", answer)
        kwargs = api.route_request.call_args.kwargs
        self.assertEqual("Named", kwargs["provider_name"])
        self.assertFalse(kwargs["require_tools"])
        parts = kwargs["messages"][0]["content"]
        self.assertEqual("text", parts[0]["type"])
        self.assertEqual("image_url", parts[1]["type"])
        self.assertTrue(parts[1]["image_url"]["url"].startswith("data:image/png;base64,"))

    def test_tool_bearing_response_is_refused(self):
        api = mock.Mock()
        api.route_request.return_value = {
            "choices": [{"message": {"content": "text", "tool_calls": [{"id": "x"}]}}]
        }
        image = _png()
        with self.assertRaisesRegex(ValueError, "call a tool"):
            RAGAgent.analyze_image(
                api, image, "describe", "Named", self._consent(image)
            )

    def test_response_text_is_bounded(self):
        api = mock.Mock()
        api.route_request.return_value = {
            "choices": [{"message": {"content": "x" * (RAGAgent.MAX_IMAGE_RESPONSE_CHARS + 1)}}]
        }
        image = _png()
        with self.assertRaisesRegex(ValueError, "16000-character"):
            RAGAgent.analyze_image(
                api, image, "describe", "Named", self._consent(image)
            )

    def test_analysis_is_read_only_and_never_ingests(self):
        api = mock.Mock()
        api.route_request.return_value = {
            "choices": [{"message": {"content": "read only"}}]
        }
        agent = object.__new__(RAGAgent)
        agent.collection = mock.Mock()
        image = _png()
        with mock.patch.object(RAGAgent, "ingest_file") as ingest, \
             mock.patch.object(RAGAgent, "add_document") as add, \
             mock.patch.object(RAGAgent, "ingest_directory") as ingest_dir:
            RAGAgent.analyze_image(
                api, image, "describe", "Named", self._consent(image)
            )
        ingest.assert_not_called()
        add.assert_not_called()
        ingest_dir.assert_not_called()
        agent.collection.add.assert_not_called()
        agent.collection.update.assert_not_called()
        agent.collection.delete.assert_not_called()

    def test_router_named_provider_excludes_other_providers(self):
        from core import router

        db = mock.Mock()
        db.get_active_providers.return_value = [
            {"id": 1, "name": "Chosen", "base_url": "https://chosen", "assigned_agent": "Scout"},
            {"id": 2, "name": "Other", "base_url": "https://other", "assigned_agent": "Scout"},
        ]
        db.decryption_errors = {}
        response = mock.Mock(status_code=200, headers={})
        response.json.return_value = {
            "choices": [{"message": {"content": "ok"}}],
            "usage": {},
        }
        with mock.patch.object(router, "get_db", return_value=db), \
             mock.patch.object(router.requests, "post", return_value=response) as post:
            router.APIManager().route_request(
                messages=[{"role": "user", "content": "hello"}],
                agent_name="Scout",
                provider_name="Chosen",
            )
        self.assertEqual(1, post.call_count)
        self.assertEqual(
            "https://chosen/v1/chat/completions", post.call_args.args[0]
        )

    def test_dispatch_set_remains_exactly_thirteen(self):
        from agents.file_agent import FileAgent

        with mock.patch.object(FileAgent, "__init__", return_value=None):
            agent = FileAgent()
            names = {item["function"]["name"] for item in agent._get_tool_definitions()}
        self.assertEqual(13, len(names))


class ImageAnalysisWorkerTests(unittest.TestCase):
    def make_chat(self):
        from gui.chat_tab import ChatTab

        chat = ChatTab.__new__(ChatTab)
        chat._conversation_epoch = 0
        chat._conversation_lock = threading.RLock()
        chat._image_analysis_in_flight = False
        chat.supervisor = mock.Mock()
        chat.image_analysis_btn = mock.Mock()
        chat._add_bubble = mock.Mock()
        chat._safe_after = lambda callback: callback() or True
        return chat

    @staticmethod
    def patch_dialogs():
        return (
            mock.patch("gui.chat_tab.filedialog.askopenfilename", return_value="image.png"),
            mock.patch("gui.chat_tab.simpledialog.askstring", side_effect=["Named", "describe"]),
            mock.patch("gui.chat_tab.messagebox.askyesno", return_value=True),
            mock.patch("builtins.open", mock.mock_open(read_data=b"image-bytes")),
        )

    def test_analysis_runs_off_main_and_second_click_is_refused(self):
        chat = self.make_chat()
        started = threading.Event()
        release = threading.Event()
        calls = []

        def analyze(*args):
            calls.append(threading.current_thread())
            started.set()
            release.wait(1)
            return "answer"

        with self.patch_dialogs()[0], self.patch_dialogs()[1], self.patch_dialogs()[2], self.patch_dialogs()[3], \
             mock.patch("agents.rag_agent.RAGAgent.analyze_image", side_effect=analyze):
            chat._analyze_image()
            self.assertTrue(started.wait(1))
            chat._analyze_image()
            release.set()
            for thread in list(calls):
                thread.join(1)
        self.assertEqual(1, len(calls))
        self.assertIsNot(calls[0], threading.current_thread())
        chat.image_analysis_btn.configure.assert_any_call(state="disabled")
        chat.image_analysis_btn.configure.assert_any_call(state="normal")

    def test_stale_epoch_publishes_nothing(self):
        chat = self.make_chat()
        release = threading.Event()
        finished = threading.Event()

        def analyze(*args):
            release.wait(1)
            return "late answer"

        with self.patch_dialogs()[0], self.patch_dialogs()[1], self.patch_dialogs()[2], self.patch_dialogs()[3], \
             mock.patch("agents.rag_agent.RAGAgent.analyze_image", side_effect=analyze):
            chat._analyze_image()
            chat._conversation_epoch += 1
            release.set()
            for thread in threading.enumerate():
                if thread.name == "steward-image-analysis":
                    thread.join(1)
                    finished.set()
                    break
            self.assertTrue(finished.is_set())
        chat._add_bubble.assert_not_called()

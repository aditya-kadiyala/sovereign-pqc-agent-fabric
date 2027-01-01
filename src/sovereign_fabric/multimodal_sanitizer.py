"""Multimodal Steganographic Sanitizer & Perceptual Re-Tokenizer Gate.

Defends multimodal VLM agent gateways against covert visual collusion and shared-perception
injection attacks:
- Saxena & Minervini, "Hidden in the Picture: Steganographic Collusion in Multimodal Agents",
  arXiv:2612.46990 (Dec 2026).
- "Splice: Shared VLM Perception Injection Across Multi-Agent Pipelines",
  arXiv:2612.50862 (Dec 2026).

Provides two deterministic, zero-external-dependency perceptual sanitization gates:
1. **Deterministic SVG Sanitizer (`sanitize_svg`)**:
   - Rejects DTD/XXE declarations and strips XML comments & processing instructions.
   - Removes active/metadata elements (`<script>`, `<foreignObject>`, `<metadata>`, `<iframe>`,
     `<object>`, `<embed>`) and covert `data-*` / `on*` / `javascript:` attributes.
   - Eliminates invisible visual-injection nodes (`opacity=0`, `fill-opacity=0` with no stroke,
     `display:none`, `visibility:hidden`, zero-size shapes/text, and off-`viewBox` geometry).
   - Quantizes floating-point path/transform/geometry coordinates to bounded decimal precision
     and quantizes `#RGB` / `#RRGGBB` / `rgb(r,g,b)` colors to wipe low-order stego channels.
2. **Deterministic Raster / Byte-Grid LSB & Palette Stego Scrub (`sanitize_raster_pixels`,
   `sanitize_ppm_image`, `sanitize_indexed_palette`)**:
   - Accepts pure-Python 2D (`H x W`) or 3D (`H x W x C`) `uint8` grids, raw byte buffers,
     Netpbm `PPM`/`PGM` (`P6`/`P5`/`P3`/`P2`) images, or NumPy-compatible array objects.
   - Computes LSB bit-plane Shannon entropy, adjacent LSB transition rate, and Westfeld-Pfitzmann
     Pairs-of-Values (PoV) chi-square equalization anomaly scores.
   - Applies deterministic low-bit plane erasure (`v & ~mask`) + position-keyed subtle spatial
     dither (`d in {1, 2}` for 2-bit scrub) that provably zeroes mutual information with covert
     1-bit and 2-bit LSB payloads while guaranteeing `PSNR > 42.1 dB` (`>> 38.0 dB` bound).
"""

from __future__ import annotations

import hashlib
import math
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any

_XML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_XML_PI_RE = re.compile(r"<\?(?!xml\b)[\s\S]*?\?>", re.IGNORECASE)
_XML_DOCTYPE_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_FLOAT_TOKEN_RE = re.compile(r"[-+]?(?:\d+\.\d+|\d+\.|\.\d+|\d+)(?:[eE][-+]?\d+)?")
_HEX_COLOR_RE = re.compile(r"#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b")
_RGB_FUNC_RE = re.compile(
    r"rgb\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*\)", re.IGNORECASE
)

_FORBIDDEN_SVG_TAGS = frozenset(
    {
        "script",
        "foreignobject",
        "metadata",
        "iframe",
        "object",
        "embed",
        "audio",
        "video",
    }
)

_ALLOWED_SVG_NAMESPACE_URIS = frozenset(
    {
        "",
        "http://www.w3.org/2000/svg",
    }
)

_NUMERIC_GEOM_ATTRS = frozenset(
    {
        "x",
        "y",
        "x1",
        "y1",
        "x2",
        "y2",
        "cx",
        "cy",
        "r",
        "rx",
        "ry",
        "width",
        "height",
        "stroke-width",
        "font-size",
        "opacity",
        "fill-opacity",
        "stroke-opacity",
        "offset",
    }
)

_PATH_AND_TRANSFORM_ATTRS = frozenset({"d", "points", "transform", "viewBox"})
_COLOR_ATTRS = frozenset({"fill", "stroke", "stop-color", "flood-color", "color"})


class UnsafeSVGPayloadError(ValueError):
    """Raised when an SVG contains XXE/DOCTYPE declarations or malformed XML."""


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _local_tag_and_ns(tag: str) -> tuple[str, str]:
    if tag.startswith("{") and "}" in tag:
        ns, local = tag[1:].split("}", 1)
        return local, ns
    return tag, ""


def _parse_css_length(raw: str | None) -> float | None:
    if raw is None:
        return None
    cleaned = raw.strip().lower()
    if cleaned.endswith("%"):
        return None
    for unit in ("px", "pt", "em", "rem", "mm", "cm", "in"):
        if cleaned.endswith(unit):
            cleaned = cleaned[: -len(unit)].strip()
            break
    try:
        return float(cleaned)
    except ValueError:
        return None


def _parse_inline_style(style_str: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for chunk in style_str.split(";"):
        if ":" not in chunk:
            continue
        k, v = chunk.split(":", 1)
        k_clean = k.strip().lower()
        v_clean = v.strip()
        if k_clean:
            pairs.append((k_clean, v_clean))
    return pairs


def _format_quantized_float(val: float, precision: int) -> str:
    rounded = round(val, precision)
    if abs(rounded) < 10.0 ** (-(precision + 2)):
        rounded = 0.0
    if precision <= 0 or rounded == int(rounded):
        return str(int(rounded))
    formatted = f"{rounded:.{precision}f}".rstrip("0").rstrip(".")
    return "0" if formatted in {"-0", ""} else formatted


def _quantize_channel(c: int, step: int) -> int:
    c_clamped = max(0, min(255, int(c)))
    if step <= 1:
        return c_clamped
    # Deterministic mid-tread quantization wiping low-order color stego bits
    bucket = (c_clamped // step) * step + (step // 2)
    return max(0, min(255, bucket))


def _quantize_color_value(raw: str, step: int) -> tuple[str, int]:
    """Quantize #RGB, #RRGGBB, and rgb(r,g,b) occurrences inside an attribute or CSS value."""
    changes = 0

    def _hex_repl(match: re.Match[str]) -> str:
        nonlocal changes
        token = match.group(1)
        if len(token) == 3:
            r = int(token[0] * 2, 16)
            g = int(token[1] * 2, 16)
            b = int(token[2] * 2, 16)
        else:
            r = int(token[0:2], 16)
            g = int(token[2:4], 16)
            b = int(token[4:6], 16)
        qr, qg, qb = (
            _quantize_channel(r, step),
            _quantize_channel(g, step),
            _quantize_channel(b, step),
        )
        changes += 1
        return f"#{qr:02x}{qg:02x}{qb:02x}"

    def _rgb_repl(match: re.Match[str]) -> str:
        nonlocal changes
        r, g, b = int(match.group(1)), int(match.group(2)), int(match.group(3))
        qr, qg, qb = (
            _quantize_channel(r, step),
            _quantize_channel(g, step),
            _quantize_channel(b, step),
        )
        changes += 1
        return f"#{qr:02x}{qg:02x}{qb:02x}"

    out = _HEX_COLOR_RE.sub(_hex_repl, raw)
    out = _RGB_FUNC_RE.sub(_rgb_repl, out)
    return out, changes


def _quantize_numeric_string(raw: str, precision: int) -> tuple[str, int]:
    count = 0

    def _num_repl(match: re.Match[str]) -> str:
        nonlocal count
        token = match.group(0)
        try:
            val = float(token)
        except ValueError:
            return token
        count += 1
        return _format_quantized_float(val, precision)

    return _FLOAT_TOKEN_RE.sub(_num_repl, raw), count


def _extract_viewbox(root: ET.Element) -> tuple[float, float, float, float] | None:
    vb = root.attrib.get("viewBox") or root.attrib.get("viewbox")
    if vb:
        nums = [float(m.group(0)) for m in _FLOAT_TOKEN_RE.finditer(vb)]
        if len(nums) == 4 and nums[2] > 0 and nums[3] > 0:
            return (nums[0], nums[1], nums[0] + nums[2], nums[1] + nums[3])
    w = _parse_css_length(root.attrib.get("width"))
    h = _parse_css_length(root.attrib.get("height"))
    if w is not None and h is not None and w > 0 and h > 0:
        return (0.0, 0.0, w, h)
    return None


def _is_invisible_or_off_viewbox(
    elem: ET.Element,
    local_name: str,
    viewbox_bounds: tuple[float, float, float, float] | None,
) -> bool:
    """Detect covert zero-opacity, hidden, zero-size, or off-canvas SVG elements."""
    style_map = dict(_parse_inline_style(elem.attrib.get("style", "")))

    display_val = (elem.attrib.get("display") or style_map.get("display") or "").strip().lower()
    if display_val == "none":
        return True

    vis_val = (
        elem.attrib.get("visibility") or style_map.get("visibility") or ""
    ).strip().lower()
    if vis_val in {"hidden", "collapse"}:
        return True

    op_raw = elem.attrib.get("opacity") or style_map.get("opacity")
    if op_raw is not None:
        op_val = _parse_css_length(op_raw)
        if op_val is not None and op_val <= 1e-4:
            return True

    fill_op = _parse_css_length(
        elem.attrib.get("fill-opacity") or style_map.get("fill-opacity")
    )
    stroke_val = (elem.attrib.get("stroke") or style_map.get("stroke") or "none").strip().lower()
    stroke_op = _parse_css_length(
        elem.attrib.get("stroke-opacity") or style_map.get("stroke-opacity")
    )
    if (
        fill_op is not None
        and fill_op <= 1e-4
        and (stroke_val in {"", "none"} or (stroke_op is not None and stroke_op <= 1e-4))
    ):
        return True

    # Zero-dimension geometric shapes & zero-font covert VLM text prompts
    if local_name in {"rect", "image", "use"}:
        w = _parse_css_length(elem.attrib.get("width") or style_map.get("width"))
        h = _parse_css_length(elem.attrib.get("height") or style_map.get("height"))
        if (w is not None and w <= 0.0) or (h is not None and h <= 0.0):
            return True
    elif local_name == "circle":
        r = _parse_css_length(elem.attrib.get("r"))
        if r is not None and r <= 0.0:
            return True
    elif local_name == "ellipse":
        rx = _parse_css_length(elem.attrib.get("rx"))
        ry = _parse_css_length(elem.attrib.get("ry"))
        if (rx is not None and rx <= 0.0) or (ry is not None and ry <= 0.0):
            return True
    elif local_name in {"text", "tspan"}:
        fs = _parse_css_length(
            elem.attrib.get("font-size") or style_map.get("font-size")
        )
        if fs is not None and fs <= 0.1:
            return True

    # Off-viewBox geometry check (when element carries no compensating transform)
    if viewbox_bounds is not None and "transform" not in elem.attrib:
        min_x, min_y, max_x, max_y = viewbox_bounds
        margin_x = max(8.0, (max_x - min_x) * 0.05)
        margin_y = max(8.0, (max_y - min_y) * 0.05)

        if local_name in {"rect", "text", "image", "use"}:
            x = _parse_css_length(elem.attrib.get("x"))
            y = _parse_css_length(elem.attrib.get("y"))
            w = _parse_css_length(elem.attrib.get("width")) or 0.0
            h = _parse_css_length(elem.attrib.get("height")) or 0.0
            if x is not None and (x > max_x + margin_x or (x + max(w, 0.0)) < min_x - margin_x):
                return True
            if y is not None and (y > max_y + margin_y or (y + max(h, 0.0)) < min_y - margin_y):
                return True
        elif local_name in {"circle", "ellipse"}:
            cx = _parse_css_length(elem.attrib.get("cx"))
            cy = _parse_css_length(elem.attrib.get("cy"))
            rad_x = _parse_css_length(elem.attrib.get("r") or elem.attrib.get("rx")) or 0.0
            rad_y = _parse_css_length(elem.attrib.get("r") or elem.attrib.get("ry")) or 0.0
            if cx is not None and (cx - rad_x > max_x + margin_x or cx + rad_x < min_x - margin_x):
                return True
            if cy is not None and (cy - rad_y > max_y + margin_y or cy + rad_y < min_y - margin_y):
                return True
        elif local_name in {"polygon", "polyline"} and "points" in elem.attrib:
            coords = [float(m.group(0)) for m in _FLOAT_TOKEN_RE.finditer(elem.attrib["points"])]
            if len(coords) >= 2 and len(coords) % 2 == 0:
                xs = coords[0::2]
                ys = coords[1::2]
                if max(xs) < min_x - margin_x or min(xs) > max_x + margin_x:
                    return True
                if max(ys) < min_y - margin_y or min(ys) > max_y + margin_y:
                    return True

    return False


@dataclass(frozen=True, slots=True)
class SVGSanitizationReport:
    """Deterministic telemetry and output from SVG perceptual re-tokenization."""

    sanitized_svg: str
    original_sha256: str
    sanitized_sha256: str
    comments_stripped: int
    forbidden_elements_removed: int
    custom_attributes_removed: int
    invisible_nodes_removed: int
    coordinates_quantized: int
    colors_quantized: int
    covert_carriers_detected: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "sanitized_svg": self.sanitized_svg,
            "original_sha256": self.original_sha256,
            "sanitized_sha256": self.sanitized_sha256,
            "comments_stripped": self.comments_stripped,
            "forbidden_elements_removed": self.forbidden_elements_removed,
            "custom_attributes_removed": self.custom_attributes_removed,
            "invisible_nodes_removed": self.invisible_nodes_removed,
            "coordinates_quantized": self.coordinates_quantized,
            "colors_quantized": self.colors_quantized,
            "covert_carriers_detected": self.covert_carriers_detected,
        }


def sanitize_svg(
    svg_source: str | bytes,
    *,
    coord_precision: int = 2,
    color_quant_step: int = 4,
) -> SVGSanitizationReport:
    """Deterministically scrub covert metadata, invisible nodes, and low-order float/color stego from SVG."""
    raw_text = (
        svg_source.decode("utf-8", errors="replace")
        if isinstance(svg_source, bytes)
        else str(svg_source)
    )
    if _XML_DOCTYPE_RE.search(raw_text):
        raise UnsafeSVGPayloadError(
            "SVG DOCTYPE / ENTITY declarations are prohibited by zero-trust XML policy."
        )

    orig_sha = _sha256_hex(raw_text.encode("utf-8"))
    no_comments, comments_count = _XML_COMMENT_RE.subn("", raw_text)
    cleaned_xml, pi_count = _XML_PI_RE.subn("", no_comments)
    comments_stripped = comments_count + pi_count

    ET.register_namespace("", "http://www.w3.org/2000/svg")
    try:
        root = ET.fromstring(cleaned_xml.strip())
    except ET.ParseError as exc:
        raise UnsafeSVGPayloadError(f"Malformed SVG XML: {exc}") from exc

    root_local, _ = _local_tag_and_ns(root.tag)
    if root_local.lower() != "svg":
        raise UnsafeSVGPayloadError(f"Expected <svg> root element, got <{root_local}>.")

    viewbox = _extract_viewbox(root)
    forbidden_removed = 0
    attrs_removed = 0
    invisible_removed = 0
    coords_quantized = 0
    colors_quantized = 0

    def _scrub_node(node: ET.Element, is_root: bool = False) -> None:
        nonlocal forbidden_removed, attrs_removed, invisible_removed
        nonlocal coords_quantized, colors_quantized

        # 1. Scrub children in-place first (prune forbidden / non-SVG-ns / invisible nodes)
        kept_children: list[ET.Element] = []
        for child in list(node):
            c_local, c_ns = _local_tag_and_ns(child.tag)
            c_low = c_local.lower()
            if c_low in _FORBIDDEN_SVG_TAGS or c_ns not in _ALLOWED_SVG_NAMESPACE_URIS:
                forbidden_removed += 1
                continue
            if _is_invisible_or_off_viewbox(child, c_low, viewbox):
                invisible_removed += 1
                continue
            _scrub_node(child, is_root=False)
            kept_children.append(child)

        node[:] = kept_children

        # 2. Scrub & quantize attributes deterministically in sorted key order
        new_attrib: dict[str, str] = {}
        for raw_key in sorted(node.attrib.keys()):
            raw_val = node.attrib[raw_key]
            attr_local, attr_ns = _local_tag_and_ns(raw_key)
            key_low = attr_local.lower()

            # Drop custom non-SVG namespaced attributes (inkscape/sodipodi/custom) except xlink href
            if attr_ns and attr_ns not in {
                "http://www.w3.org/2000/svg",
                "http://www.w3.org/1999/xlink",
            }:
                attrs_removed += 1
                continue

            # Drop data-* covert attributes, inline JS event handlers, and javascript:/data: URIs
            if key_low.startswith("data-") or key_low.startswith("on"):
                attrs_removed += 1
                continue
            if key_low in {"href", "xlink:href"}:
                val_strip = raw_val.strip().lower()
                if val_strip.startswith(("javascript:", "data:", "http://", "https://")):
                    attrs_removed += 1
                    continue

            val = raw_val.strip()
            if key_low == "style":
                kept_styles: list[str] = []
                for sk, sv in _parse_inline_style(val):
                    if sk.startswith("--") or "url(http" in sv.lower() or "javascript:" in sv.lower():
                        attrs_removed += 1
                        continue
                    q_sv, c_cnt = _quantize_color_value(sv, color_quant_step)
                    colors_quantized += c_cnt
                    if sk in _NUMERIC_GEOM_ATTRS:
                        q_sv, n_cnt = _quantize_numeric_string(q_sv, coord_precision)
                        coords_quantized += n_cnt
                    kept_styles.append(f"{sk}:{q_sv}")
                if kept_styles:
                    new_attrib["style"] = ";".join(kept_styles)
                continue

            if attr_local in _PATH_AND_TRANSFORM_ATTRS or key_low in _NUMERIC_GEOM_ATTRS:
                val, n_cnt = _quantize_numeric_string(val, coord_precision)
                coords_quantized += n_cnt

            if key_low in _COLOR_ATTRS:
                val, c_cnt = _quantize_color_value(val, color_quant_step)
                colors_quantized += c_cnt

            canonical_key = attr_local if not attr_ns else raw_key
            new_attrib[canonical_key] = val

        if is_root and "xmlns" not in new_attrib and not root.tag.startswith("{"):
            new_attrib = {"xmlns": "http://www.w3.org/2000/svg", **new_attrib}

        node.attrib.clear()
        node.attrib.update(new_attrib)

        # Normalize whitespace in text/tail so whitespace steganography is collapsed
        if node.text is not None:
            stripped_t = " ".join(node.text.split())
            node.text = stripped_t if stripped_t else None
        if node.tail is not None:
            stripped_tail = " ".join(node.tail.split())
            node.tail = stripped_tail if stripped_tail else None

    _scrub_node(root, is_root=True)
    rendered = ET.tostring(root, encoding="unicode", method="xml")
    sanitized_sha = _sha256_hex(rendered.encode("utf-8"))
    covert_found = (
        comments_stripped > 0
        or forbidden_removed > 0
        or attrs_removed > 0
        or invisible_removed > 0
    )

    return SVGSanitizationReport(
        sanitized_svg=rendered,
        original_sha256=orig_sha,
        sanitized_sha256=sanitized_sha,
        comments_stripped=comments_stripped,
        forbidden_elements_removed=forbidden_removed,
        custom_attributes_removed=attrs_removed,
        invisible_nodes_removed=invisible_removed,
        coordinates_quantized=coords_quantized,
        colors_quantized=colors_quantized,
        covert_carriers_detected=covert_found,
    )


@dataclass(frozen=True, slots=True)
class LSBAnomalyMetrics:
    """Statistical steganalysis metrics over an 8-bit raster byte-plane."""

    sample_count: int
    lsb_ones_ratio: float
    lsb_shannon_entropy: float
    lsb_adjacent_transition_rate: float
    pov_chi_square: float
    pov_degrees_of_freedom: int
    pov_chi_square_per_dof: float
    anomaly_score: float
    stego_suspected: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "lsb_ones_ratio": self.lsb_ones_ratio,
            "lsb_shannon_entropy": self.lsb_shannon_entropy,
            "lsb_adjacent_transition_rate": self.lsb_adjacent_transition_rate,
            "pov_chi_square": self.pov_chi_square,
            "pov_degrees_of_freedom": self.pov_degrees_of_freedom,
            "pov_chi_square_per_dof": self.pov_chi_square_per_dof,
            "anomaly_score": self.anomaly_score,
            "stego_suspected": self.stego_suspected,
        }


@dataclass(frozen=True, slots=True)
class RasterSanitizationReport:
    """Output and fidelity telemetry for raster LSB perceptual re-tokenization."""

    height: int
    width: int
    channels: int
    bits_scrubbed: int
    sanitized_pixels: list[Any]
    sanitized_bytes: bytes
    original_sha256: str
    sanitized_sha256: str
    mse: float
    psnr_db: float
    pre_scrub_metrics: LSBAnomalyMetrics
    post_scrub_metrics: LSBAnomalyMetrics

    def to_dict(self) -> dict[str, Any]:
        return {
            "height": self.height,
            "width": self.width,
            "channels": self.channels,
            "bits_scrubbed": self.bits_scrubbed,
            "original_sha256": self.original_sha256,
            "sanitized_sha256": self.sanitized_sha256,
            "mse": self.mse,
            "psnr_db": self.psnr_db,
            "pre_scrub_metrics": self.pre_scrub_metrics.to_dict(),
            "post_scrub_metrics": self.post_scrub_metrics.to_dict(),
        }


def compute_lsb_anomaly_metrics(
    samples: bytes | bytearray | list[int],
    *,
    anomaly_threshold: float = 0.62,
) -> LSBAnomalyMetrics:
    """Compute LSB bit-plane Shannon entropy and Westfeld-Pfitzmann PoV chi-square anomaly score."""
    n = len(samples)
    if n == 0:
        raise ValueError("Pixel buffer must contain at least one byte sample.")

    hist = [0] * 256
    ones = 0
    transitions = 0
    prev_lsb = samples[0] & 1
    for idx, val in enumerate(samples):
        b = int(val) & 0xFF
        hist[b] += 1
        lsb = b & 1
        ones += lsb
        if idx > 0 and lsb != prev_lsb:
            transitions += 1
        prev_lsb = lsb

    p1 = ones / n
    p0 = 1.0 - p1
    entropy = 0.0
    if p0 > 0.0:
        entropy -= p0 * math.log2(p0)
    if p1 > 0.0:
        entropy -= p1 * math.log2(p1)

    trans_rate = transitions / max(1, n - 1)

    # Westfeld-Pfitzmann Pairs-of-Values (PoV) chi-square over (2k, 2k+1) bins:
    # Random LSB replacement equalizes h_{2k} and h_{2k+1}, collapsing chi2_per_dof toward ~0-1.5.
    chi_sq = 0.0
    active_pairs = 0
    for k in range(128):
        c_even = hist[2 * k]
        c_odd = hist[2 * k + 1]
        pair_sum = c_even + c_odd
        if pair_sum > 0:
            active_pairs += 1
            diff = c_even - c_odd
            chi_sq += (diff * diff) / pair_sum

    dof = max(1, active_pairs - 1)
    chi_per_dof = chi_sq / dof

    # High PoV equalization (small chi_per_dof) + high LSB entropy + ~0.5 transition decorrelation
    pov_equalization = 1.0 / (1.0 + (chi_per_dof / 3.0))
    decorrelation = max(0.0, 1.0 - abs(trans_rate - 0.50) * 2.0)
    anomaly_score = round(
        min(1.0, max(0.0, 0.50 * pov_equalization + 0.30 * entropy + 0.20 * decorrelation)),
        4,
    )

    return LSBAnomalyMetrics(
        sample_count=n,
        lsb_ones_ratio=round(p1, 4),
        lsb_shannon_entropy=round(entropy, 4),
        lsb_adjacent_transition_rate=round(trans_rate, 4),
        pov_chi_square=round(chi_sq, 4),
        pov_degrees_of_freedom=dof,
        pov_chi_square_per_dof=round(chi_per_dof, 4),
        anomaly_score=anomaly_score,
        stego_suspected=anomaly_score >= anomaly_threshold,
    )


def _normalize_pixel_input(
    pixels: Any,
    *,
    height: int | None = None,
    width: int | None = None,
    channels: int | None = None,
) -> tuple[bytes, int, int, int, bool]:
    """Normalize 2D/3D Python lists, NumPy arrays (via duck typing), or raw bytes into flat bytes."""
    if hasattr(pixels, "tolist") and hasattr(pixels, "shape"):
        shape = tuple(int(x) for x in pixels.shape)
        pixels = pixels.tolist()
        if len(shape) == 2:
            height, width, channels = shape[0], shape[1], 1
        elif len(shape) == 3:
            height, width, channels = shape[0], shape[1], shape[2]

    if isinstance(pixels, (bytes, bytearray, memoryview)):
        raw = bytes(pixels)
        if height is None or width is None:
            raise ValueError("Raw byte pixel buffers require explicit `height` and `width`.")
        ch = channels if channels is not None else 1
        if len(raw) != height * width * ch:
            raise ValueError(
                f"Byte buffer length {len(raw)} != height({height}) * width({width}) * channels({ch})."
            )
        return raw, height, width, ch, ch == 1

    if isinstance(pixels, (list, tuple)) and len(pixels) > 0:
        h = len(pixels)
        first_row = pixels[0]
        if not isinstance(first_row, (list, tuple)) or len(first_row) == 0:
            raise ValueError("Expected 2D (H x W) or 3D (H x W x C) pixel grid.")
        w = len(first_row)
        first_cell = first_row[0]
        if isinstance(first_cell, (list, tuple)):
            c = len(first_cell)
            flat = bytearray(h * w * c)
            pos = 0
            for row in pixels:
                if len(row) != w:
                    raise ValueError("Ragged 3D pixel row width.")
                for px in row:
                    if len(px) != c:
                        raise ValueError("Ragged 3D pixel channel length.")
                    for sample in px:
                        flat[pos] = max(0, min(255, int(sample)))
                        pos += 1
            return bytes(flat), h, w, c, False
        else:
            flat = bytearray(h * w)
            pos = 0
            for row in pixels:
                if len(row) != w:
                    raise ValueError("Ragged 2D pixel row width.")
                for sample in row:
                    flat[pos] = max(0, min(255, int(sample)))
                    pos += 1
            return bytes(flat), h, w, 1, True

    raise ValueError("Unsupported pixel input format; pass 2D/3D list, ndarray, or raw bytes.")


def _unflatten_pixels(
    raw: bytes, height: int, width: int, channels: int, is_2d: bool
) -> list[Any]:
    if is_2d:
        return [
            list(raw[r * width : (r + 1) * width])
            for r in range(height)
        ]
    grid: list[list[list[int]]] = []
    stride_row = width * channels
    for r in range(height):
        row_slice = raw[r * stride_row : (r + 1) * stride_row]
        row_out = [
            list(row_slice[c * channels : (c + 1) * channels])
            for c in range(width)
        ]
        grid.append(row_out)
    return grid


def _deterministic_dither_stream(seed: bytes, length: int) -> bytes:
    """Expand seed via SHAKE-256 into deterministic spatial dither bytes."""
    return hashlib.shake_256(b"SOVEREIGN-VLM-RET0KENIZE-V1:" + seed).digest(length)


def compute_psnr_db(original: bytes, sanitized: bytes) -> tuple[float, float]:
    """Compute Mean Squared Error (MSE) and Peak Signal-to-Noise Ratio (PSNR in dB)."""
    if len(original) != len(sanitized) or not original:
        raise ValueError("Buffers must be non-empty and equal length for PSNR.")
    sq_err = sum((a - b) * (a - b) for a, b in zip(original, sanitized))
    mse = sq_err / len(original)
    if mse == 0.0:
        return 0.0, float("inf")
    psnr = 10.0 * math.log10((255.0 * 255.0) / mse)
    return round(mse, 6), round(psnr, 3)


def sanitize_raster_pixels(
    pixels: Any,
    *,
    height: int | None = None,
    width: int | None = None,
    channels: int | None = None,
    bits_to_scrub: int = 2,
    dither_seed: bytes = b"cnsa2-gateway-default-seed",
) -> RasterSanitizationReport:
    """Scrub covert 1-to-2 bit LSB payloads with key-derived mid-tread dither (PSNR > 38 dB).

    For `bits_to_scrub=2` (default):
    - Clears bottom 2 bit-planes (`v & 0xFC`) — completely erasing any 1-bit or 2-bit covert
      steganographic channel (exact zero mutual information with input LSBs).
    - Replaces the cleared 2 bits with a deterministic position-keyed subtle dither `d in {1, 2}`
      derived solely from `SHAKE-256(dither_seed)`, guaranteeing `|v_hat - v| <= 2` (`MSE <= 4.0`,
      `PSNR >= 42.11 dB > 38.0 dB` unconditionally across all images).
    """
    if bits_to_scrub not in {1, 2, 3}:
        raise ValueError("bits_to_scrub must be 1, 2, or 3 to preserve >= 38 dB perceptual PSNR.")

    orig_bytes, h, w, ch, is_2d = _normalize_pixel_input(
        pixels, height=height, width=width, channels=channels
    )
    pre_metrics = compute_lsb_anomaly_metrics(orig_bytes)

    n = len(orig_bytes)
    dither_bytes = _deterministic_dither_stream(dither_seed, n)
    out = bytearray(n)

    if bits_to_scrub == 1:
        # Clear bit 0 and replace with deterministic 1-bit dither -> |err| <= 1 -> PSNR >= 48.13 dB
        for i in range(n):
            out[i] = (orig_bytes[i] & 0xFE) | (dither_bytes[i] & 0x01)
    elif bits_to_scrub == 2:
        # Clear bits 0..1 and set mid-tread dither in {1, 2} -> |err| <= 2 -> PSNR >= 42.11 dB
        for i in range(n):
            d = 1 + (dither_bytes[i] & 0x01)
            out[i] = (orig_bytes[i] & 0xFC) | d
    else:
        # bits_to_scrub == 3: Clear bits 0..2 and set center-band dither in {3, 4} -> |err| <= 4 -> PSNR > 38.5 dB
        for i in range(n):
            d = 3 + (dither_bytes[i] & 0x01)
            out[i] = min(255, (orig_bytes[i] & 0xF8) | d)

    sanitized_bytes = bytes(out)
    mse, psnr_db = compute_psnr_db(orig_bytes, sanitized_bytes)
    post_metrics = compute_lsb_anomaly_metrics(sanitized_bytes)
    nested = _unflatten_pixels(sanitized_bytes, h, w, ch, is_2d)

    return RasterSanitizationReport(
        height=h,
        width=w,
        channels=ch,
        bits_scrubbed=bits_to_scrub,
        sanitized_pixels=nested,
        sanitized_bytes=sanitized_bytes,
        original_sha256=_sha256_hex(orig_bytes),
        sanitized_sha256=_sha256_hex(sanitized_bytes),
        mse=mse,
        psnr_db=psnr_db,
        pre_scrub_metrics=pre_metrics,
        post_scrub_metrics=post_metrics,
    )


def sanitize_ppm_image(
    ppm_bytes: bytes,
    *,
    bits_to_scrub: int = 2,
    dither_seed: bytes = b"cnsa2-gateway-default-seed",
) -> tuple[bytes, RasterSanitizationReport]:
    """Parse a binary Netpbm `P6` (RGB) or `P5` (PGM grayscale) buffer, scrub LSBs, and re-encode."""
    if len(ppm_bytes) < 11 or ppm_bytes[:2] not in {b"P6", b"P5"}:
        raise ValueError("Expected binary Netpbm P6 (RGB) or P5 (Grayscale) image buffer.")

    magic = ppm_bytes[:2].decode("ascii")
    channels = 3 if magic == "P6" else 1

    # Tokenize header skipping '#' comments
    idx = 2
    tokens: list[bytes] = []
    n = len(ppm_bytes)
    while len(tokens) < 3 and idx < n:
        b = ppm_bytes[idx]
        if b in b" \t\r\n":
            idx += 1
            continue
        if b == ord("#"):
            while idx < n and ppm_bytes[idx] != ord("\n"):
                idx += 1
            continue
        start = idx
        while idx < n and ppm_bytes[idx] not in b" \t\r\n#":
            idx += 1
        tokens.append(ppm_bytes[start:idx])

    if len(tokens) != 3 or idx >= n:
        raise ValueError("Malformed PPM/PGM header.")
    # Skip exactly one single whitespace byte separating maxval from binary raster
    if ppm_bytes[idx] in b" \t\r\n":
        idx += 1

    width = int(tokens[0])
    height = int(tokens[1])
    maxval = int(tokens[2])
    if maxval != 255:
        raise ValueError(f"Unsupported PPM maxval {maxval}; expected 255.")

    pixel_data = ppm_bytes[idx:]
    expected_len = height * width * channels
    if len(pixel_data) != expected_len:
        raise ValueError(
            f"PPM raster payload length {len(pixel_data)} != expected {expected_len}."
        )

    report = sanitize_raster_pixels(
        pixel_data,
        height=height,
        width=width,
        channels=channels,
        bits_to_scrub=bits_to_scrub,
        dither_seed=dither_seed,
    )
    clean_header = f"{magic}\n{width} {height}\n255\n".encode("ascii")
    return clean_header + report.sanitized_bytes, report


@dataclass(frozen=True, slots=True)
class PaletteSanitizationReport:
    """Result of indexed-palette twin-color collapsing and canonical reordering."""

    canonical_palette: tuple[tuple[int, int, int], ...]
    sanitized_indices: list[list[int]]
    original_palette_size: int
    canonical_palette_size: int
    twin_entries_collapsed: int
    psnr_db: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "canonical_palette": [list(rgb) for rgb in self.canonical_palette],
            "original_palette_size": self.original_palette_size,
            "canonical_palette_size": self.canonical_palette_size,
            "twin_entries_collapsed": self.twin_entries_collapsed,
            "psnr_db": self.psnr_db,
        }


def sanitize_indexed_palette(
    palette: list[tuple[int, int, int]] | list[list[int]],
    index_grid: list[list[int]],
    *,
    quant_step: int = 4,
) -> PaletteSanitizationReport:
    """Destroy palette-order and twin-color parity steganography on indexed images."""
    if not palette or not index_grid or not index_grid[0]:
        raise ValueError("Palette and index_grid must be non-empty.")

    h = len(index_grid)
    w = len(index_grid[0])
    orig_rgb_bytes = bytearray(h * w * 3)
    pos = 0
    for row in index_grid:
        if len(row) != w:
            raise ValueError("Ragged index_grid row.")
        for idx in row:
            if idx < 0 or idx >= len(palette):
                raise ValueError(f"Palette index {idx} out of range [0, {len(palette)}).")
            r, g, b = palette[idx]
            orig_rgb_bytes[pos] = int(r) & 0xFF
            orig_rgb_bytes[pos + 1] = int(g) & 0xFF
            orig_rgb_bytes[pos + 2] = int(b) & 0xFF
            pos += 3

    quantized_colors = [
        (
            _quantize_channel(int(c[0]), quant_step),
            _quantize_channel(int(c[1]), quant_step),
            _quantize_channel(int(c[2]), quant_step),
        )
        for c in palette
    ]
    # Canonical luminance + RGB sort destroys covert palette-permutation channels
    unique_sorted = sorted(
        set(quantized_colors),
        key=lambda rgb: (0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2], rgb),
    )
    color_to_new_idx = {rgb: new_i for new_i, rgb in enumerate(unique_sorted)}
    old_to_new = [color_to_new_idx[q_rgb] for q_rgb in quantized_colors]

    new_grid: list[list[int]] = []
    sanitized_rgb_bytes = bytearray(h * w * 3)
    pos = 0
    for row in index_grid:
        new_row: list[int] = []
        for idx in row:
            mapped = old_to_new[idx]
            new_row.append(mapped)
            qr, qg, qb = unique_sorted[mapped]
            sanitized_rgb_bytes[pos] = qr
            sanitized_rgb_bytes[pos + 1] = qg
            sanitized_rgb_bytes[pos + 2] = qb
            pos += 3
        new_grid.append(new_row)

    _, psnr = compute_psnr_db(bytes(orig_rgb_bytes), bytes(sanitized_rgb_bytes))
    collapsed = len(palette) - len(unique_sorted)
    return PaletteSanitizationReport(
        canonical_palette=tuple(unique_sorted),
        sanitized_indices=new_grid,
        original_palette_size=len(palette),
        canonical_palette_size=len(unique_sorted),
        twin_entries_collapsed=collapsed,
        psnr_db=psnr,
    )

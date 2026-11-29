#!/usr/bin/env python3
"""Pure-stdlib icon and Windows version-resource generators for compiled SOCLens apps."""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _encode_png_rgba(width: int, height: int, rgba: bytes) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    stride = width * 4
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)
        start = y * stride
        raw_rows.extend(rgba[start : start + stride])
    idat = zlib.compress(bytes(raw_rows), level=9)
    return (
        _PNG_SIGNATURE
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def _clamp_u8(val: float) -> int:
    if val <= 0.0:
        return 0
    if val >= 255.0:
        return 255
    return int(round(val))


def _blend_rgba(
    dst: tuple[float, float, float, float],
    src: tuple[float, float, float, float],
) -> tuple[float, float, float, float]:
    dr, dg, db, da = dst
    sr, sg, sb, sa = src
    out_a = sa + da * (1.0 - sa)
    if out_a <= 1e-6:
        return 0.0, 0.0, 0.0, 0.0
    inv = 1.0 - sa
    return (
        (sr * sa + dr * da * inv) / out_a,
        (sg * sa + dg * da * inv) / out_a,
        (sb * sa + db * da * inv) / out_a,
        out_a,
    )


def _smoothstep(edge0: float, edge1: float, x: float) -> float:
    if edge1 <= edge0:
        return 1.0 if x >= edge1 else 0.0
    t = max(0.0, min(1.0, (x - edge0) / (edge1 - edge0)))
    return t * t * (3.0 - 2.0 * t)


def render_soclens_png(size: int) -> bytes:
    """Render a crisp anti-aliased ``size x size`` RGBA PNG icon matching SOCLens branding."""
    if size < 16:
        raise ValueError(f"Icon size must be >= 16 (got {size})")

    buf = bytearray(size * size * 4)
    aa = 1.35 / size
    margin = 0.06
    half_box = 0.5 - margin
    corner_r = 0.21

    for py in range(size):
        ny = (py + 0.5) / size - 0.5
        for px in range(size):
            nx = (px + 0.5) / size - 0.5

            # Rounded-square SDF for outer badge
            qx = abs(nx) - (half_box - corner_r)
            qy = abs(ny) - (half_box - corner_r)
            outside = math.hypot(max(qx, 0.0), max(qy, 0.0))
            inside = min(max(qx, qy), 0.0)
            sd_box = outside + inside - corner_r
            alpha_box = 1.0 - _smoothstep(-aa, aa, sd_box)
            if alpha_box <= 0.001:
                continue

            # Diagonal SOCLens brand gradient (#1f6feb -> #39c5cf)
            t_grad = max(0.0, min(1.0, (nx + ny + 0.72) / 1.44))
            bg_r = 31.0 + (57.0 - 31.0) * t_grad
            bg_g = 111.0 + (197.0 - 111.0) * t_grad
            bg_b = 235.0 + (207.0 - 235.0) * t_grad
            pixel = (bg_r, bg_g, bg_b, alpha_box)

            # Dark inner lens backing disc
            r_dist = math.hypot(nx, ny)
            disc_alpha = (1.0 - _smoothstep(0.285 - aa, 0.285 + aa, r_dist)) * 0.72 * alpha_box
            if disc_alpha > 0.001:
                pixel = _blend_rgba(pixel, (13.0, 17.0, 23.0, disc_alpha))

            # Outer bright lens ring
            ring_dist = abs(r_dist - 0.235)
            ring_alpha = (1.0 - _smoothstep(0.032 - aa, 0.032 + aa, ring_dist)) * 0.96 * alpha_box
            if ring_alpha > 0.001:
                pixel = _blend_rgba(pixel, (240.0, 248.0, 255.0, ring_alpha))

            # Subtle inner cyan reticle ring
            inner_ring = abs(r_dist - 0.135)
            inner_alpha = (1.0 - _smoothstep(0.015 - aa, 0.015 + aa, inner_ring)) * 0.75 * alpha_box
            if inner_alpha > 0.001:
                pixel = _blend_rgba(pixel, (121.0, 224.0, 255.0, inner_alpha))

            # Four crosshair ticks outside inner ring
            tick_h = (abs(ny) < 0.018) and (0.16 <= abs(nx) <= 0.295)
            tick_v = (abs(nx) < 0.018) and (0.16 <= abs(ny) <= 0.295)
            if tick_h or tick_v:
                d_tick = abs(ny) if tick_h else abs(nx)
                tick_alpha = (1.0 - _smoothstep(0.014 - aa, 0.014 + aa, d_tick)) * 0.88 * alpha_box
                if tick_alpha > 0.001:
                    pixel = _blend_rgba(pixel, (255.0, 255.0, 255.0, tick_alpha))

            # Central bright lens dot
            dot_alpha = (1.0 - _smoothstep(0.052 - aa, 0.052 + aa, r_dist)) * alpha_box
            if dot_alpha > 0.001:
                pixel = _blend_rgba(pixel, (255.0, 255.0, 255.0, dot_alpha))

            idx = (py * size + px) * 4
            buf[idx] = _clamp_u8(pixel[0])
            buf[idx + 1] = _clamp_u8(pixel[1])
            buf[idx + 2] = _clamp_u8(pixel[2])
            buf[idx + 3] = _clamp_u8(pixel[3] * 255.0)

    return _encode_png_rgba(size, size, bytes(buf))


def write_png(dest: Path, size: int = 256) -> Path:
    """Write a PNG icon at ``dest``."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(render_soclens_png(size))
    return dest


def write_svg(dest: Path) -> Path:
    """Write a crisp scalable SVG icon at ``dest``."""
    svg = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" fill="none">
  <defs>
    <linearGradient id="slGrad" x1="20" y1="20" x2="236" y2="236" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#1f6feb"/>
      <stop offset="100%" stop-color="#39c5cf"/>
    </linearGradient>
  </defs>
  <rect x="16" y="16" width="224" height="224" rx="54" fill="url(#slGrad)"/>
  <circle cx="128" cy="128" r="74" fill="#0d1117" fill-opacity="0.72"/>
  <circle cx="128" cy="128" r="60" stroke="#f0f8ff" stroke-width="14"/>
  <circle cx="128" cy="128" r="34" stroke="#79e0ff" stroke-width="6" stroke-opacity="0.8"/>
  <line x1="128" y1="52" x2="128" y2="82" stroke="#ffffff" stroke-width="8" stroke-linecap="round"/>
  <line x1="128" y1="174" x2="128" y2="204" stroke="#ffffff" stroke-width="8" stroke-linecap="round"/>
  <line x1="52" y1="128" x2="82" y2="128" stroke="#ffffff" stroke-width="8" stroke-linecap="round"/>
  <line x1="174" y1="128" x2="204" y2="128" stroke="#ffffff" stroke-width="8" stroke-linecap="round"/>
  <circle cx="128" cy="128" r="14" fill="#ffffff"/>
</svg>
"""
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(svg, encoding="utf-8")
    return dest


def write_ico(dest: Path, sizes: tuple[int, ...] = (16, 32, 48, 64, 128, 256)) -> Path:
    """Write a multi-resolution Windows ``.ico`` container using embedded PNG layers."""
    png_layers = [(sz, render_soclens_png(sz)) for sz in sizes]
    header = struct.pack("<HHH", 0, 1, len(png_layers))
    offset = 6 + 16 * len(png_layers)
    entries = bytearray()
    payload = bytearray()

    for sz, png_bytes in png_layers:
        dim_byte = 0 if sz >= 256 else sz
        entries.extend(
            struct.pack(
                "<BBBBHHII",
                dim_byte,
                dim_byte,
                0,
                0,
                1,
                32,
                len(png_bytes),
                offset,
            )
        )
        payload.extend(png_bytes)
        offset += len(png_bytes)

    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(header + bytes(entries) + bytes(payload))
    return dest


def write_icns(dest: Path) -> Path:
    """Write a macOS ``.icns`` container using PNG-encoded icon chunks."""
    chunk_specs: tuple[tuple[bytes, int], ...] = (
        (b"icp4", 16),
        (b"icp5", 32),
        (b"icp6", 64),
        (b"ic07", 128),
        (b"ic08", 256),
        (b"ic09", 512),
    )
    body = bytearray()
    for os_type, sz in chunk_specs:
        png_bytes = render_soclens_png(sz)
        body.extend(os_type)
        body.extend(struct.pack(">I", 8 + len(png_bytes)))
        body.extend(png_bytes)

    total_len = 8 + len(body)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(b"icns" + struct.pack(">I", total_len) + bytes(body))
    return dest


def parse_version_quad(version: str) -> tuple[int, int, int, int]:
    """Parse ``MAJOR.MINOR.PATCH`` strings into a 4-tuple for Windows PE metadata."""
    clean = version.lstrip("v").split("+", 1)[0].split("-", 1)[0]
    nums: list[int] = []
    for part in clean.split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        nums.append(int(digits) if digits else 0)
    while len(nums) < 4:
        nums.append(0)
    return (nums[0], nums[1], nums[2], nums[3])


def write_windows_version_file(
    dest: Path,
    *,
    version: str,
    internal_name: str,
    original_filename: str,
    description: str,
) -> Path:
    """Write a PyInstaller Windows PE version resource file."""
    quad = parse_version_quad(version)
    clean_ver = version.lstrip("v").strip()
    content = f"""# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={quad},
    prodvers={quad},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo(
      [
        StringTable(
          u'040904B0',
          [
            StringStruct('CompanyName', 'SOCLens'),
            StringStruct('FileDescription', {description!r}),
            StringStruct('FileVersion', {clean_ver!r}),
            StringStruct('InternalName', {internal_name!r}),
            StringStruct('LegalCopyright', 'Copyright (c) 2026 Sean (justsean9). PolyForm-Noncommercial-1.0.0'),
            StringStruct('OriginalFilename', {original_filename!r}),
            StringStruct('ProductName', 'SOCLens'),
            StringStruct('ProductVersion', {clean_ver!r})
          ]
        )
      ]
    ),
    VarFileInfo([VarStruct(u'Translation', [1033, 1200])])
  ]
)
"""
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content, encoding="utf-8")
    return dest

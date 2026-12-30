// Minimal strict DER/ASN.1 parser for X.509 certificates and ECDSA signatures.

export function parseDer(bytes, offset = 0, limit = bytes.length) {
  if (offset >= limit) {
    throw new Error("DER: unexpected end of input at " + offset);
  }
  const start = offset;
  const tagByte = bytes[offset++];
  const tagClass = (tagByte & 0xc0) >> 6; // 0=universal, 1=app, 2=context, 3=private
  const constructed = (tagByte & 0x20) !== 0;
  let tagNumber = tagByte & 0x1f;
  if (tagNumber === 0x1f) {
    tagNumber = 0;
    let b;
    do {
      if (offset >= limit) throw new Error("DER: truncated high-tag");
      b = bytes[offset++];
      tagNumber = (tagNumber << 7) | (b & 0x7f);
    } while ((b & 0x80) !== 0);
  }

  if (offset >= limit) throw new Error("DER: missing length byte");
  let length = bytes[offset++];
  if ((length & 0x80) !== 0) {
    const numOctets = length & 0x7f;
    if (numOctets === 0 || numOctets > 4) {
      throw new Error("DER: unsupported length octets " + numOctets);
    }
    if (offset + numOctets > limit) throw new Error("DER: truncated length");
    length = 0;
    for (let i = 0; i < numOctets; i++) {
      length = (length << 8) | bytes[offset++];
    }
  }

  const valueStart = offset;
  const end = valueStart + length;
  if (end > limit) {
    throw new Error("DER: value extends past limit (" + end + " > " + limit + ")");
  }

  const node = {
    tagByte,
    tagClass,
    constructed,
    tagNumber,
    start,
    valueStart,
    end,
    length,
    raw: bytes.subarray(start, end),
    value: bytes.subarray(valueStart, end),
    children: null,
  };

  if (constructed) {
    const children = [];
    let pos = valueStart;
    while (pos < end) {
      const child = parseDer(bytes, pos, end);
      children.push(child);
      pos = child.end;
    }
    node.children = children;
  }

  return node;
}

export function decodeOid(bytes) {
  if (!bytes || bytes.length === 0) throw new Error("DER: empty OID");
  const first = bytes[0];
  const parts = [Math.floor(first / 40), first % 40];
  let acc = 0;
  for (let i = 1; i < bytes.length; i++) {
    const b = bytes[i];
    acc = acc * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) {
      parts.push(acc);
      acc = 0;
    }
  }
  return parts.join(".");
}

export function decodeBitString(node) {
  if (node.tagByte !== 0x03 || node.value.length < 1) {
    throw new Error("DER: expected BIT STRING");
  }
  const unusedBits = node.value[0];
  if (unusedBits > 7) throw new Error("DER: invalid unusedBits " + unusedBits);
  return { unusedBits, bytes: node.value.subarray(1) };
}

export function decodeDerString(node) {
  // UTF8String (12), PrintableString (19), IA5String (22), TeletexString (20), BMPString (30)
  const dec = new TextDecoder("utf-8", { fatal: false });
  return dec.decode(node.value);
}

export function decodeDerTime(node) {
  const s = new TextDecoder("ascii").decode(node.value);
  if (node.tagByte === 0x17) {
    // UTCTime: YYMMDDHHMMSSZ
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (!m) throw new Error("DER: invalid UTCTime " + s);
    let year = parseInt(m[1], 10);
    year += year >= 50 ? 1900 : 2000;
    return new Date(Date.UTC(year, +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
  }
  if (node.tagByte === 0x18) {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/.exec(s);
    if (!m) throw new Error("DER: invalid GeneralizedTime " + s);
    return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
  }
  throw new Error("DER: expected time tag, got 0x" + node.tagByte.toString(16));
}

// Convert DER-encoded ECDSA signature SEQUENCE { INTEGER r, INTEGER s } to raw IEEE P1363 (r || s)
export function derEcdsaToP1363(derSig, componentBytes = 32) {
  const seq = parseDer(derSig);
  if (seq.tagByte !== 0x30 || !seq.children || seq.children.length !== 2) {
    throw new Error("Invalid DER ECDSA signature structure");
  }
  const [rNode, sNode] = seq.children;
  if (rNode.tagByte !== 0x02 || sNode.tagByte !== 0x02) {
    throw new Error("Invalid DER ECDSA INTEGER components");
  }
  const out = new Uint8Array(componentBytes * 2);
  copyUnsignedInt(rNode.value, out, 0, componentBytes);
  copyUnsignedInt(sNode.value, out, componentBytes, componentBytes);
  return out;
}

function copyUnsignedInt(src, dst, dstOffset, size) {
  let start = 0;
  while (start < src.length - 1 && src[start] === 0x00) start++;
  const len = src.length - start;
  if (len > size) {
    throw new Error("ECDSA integer component too large: " + len + " > " + size);
  }
  dst.set(src.subarray(start), dstOffset + (size - len));
}

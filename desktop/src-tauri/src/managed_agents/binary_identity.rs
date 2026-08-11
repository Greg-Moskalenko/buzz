use sha2::{Digest, Sha256};

/// Stable executable-code identity. Mach-O signing replaces only the
/// LC_CODE_SIGNATURE payload, so that payload and its offset/size words are
/// excluded; every other byte remains bound. Other formats use the full file.
pub(crate) fn executable_identity_sha256(bytes: &[u8]) -> Result<String, String> {
    let Some((command_offset, signature_offset, signature_size)) = macho_signature(bytes)? else {
        return Ok(hex::encode(Sha256::digest(bytes)));
    };
    let signature_end = signature_offset
        .checked_add(signature_size)
        .ok_or_else(|| "Mach-O code-signature range overflow".to_string())?;
    if command_offset + 16 > signature_offset || signature_end > bytes.len() {
        return Err("Mach-O code-signature range is invalid".into());
    }
    let mut hasher = Sha256::new();
    hasher.update(&bytes[..command_offset + 8]);
    hasher.update([0_u8; 8]);
    hasher.update(&bytes[command_offset + 16..signature_offset]);
    hasher.update(&bytes[signature_end..]);
    Ok(hex::encode(hasher.finalize()))
}

fn macho_signature(bytes: &[u8]) -> Result<Option<(usize, usize, usize)>, String> {
    let Some(magic) = bytes.get(..4) else {
        return Ok(None);
    };
    let (little_endian, header_size): (bool, usize) = match magic {
        [0xcf, 0xfa, 0xed, 0xfe] => (true, 32),
        [0xce, 0xfa, 0xed, 0xfe] => (true, 28),
        [0xfe, 0xed, 0xfa, 0xcf] => (false, 32),
        [0xfe, 0xed, 0xfa, 0xce] => (false, 28),
        _ => return Ok(None),
    };
    let read_u32 = |offset: usize| -> Result<u32, String> {
        let bytes: [u8; 4] = bytes
            .get(offset..offset + 4)
            .ok_or_else(|| "truncated Mach-O header".to_string())?
            .try_into()
            .map_err(|_| "invalid Mach-O word".to_string())?;
        Ok(if little_endian {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    };
    let commands = read_u32(16)? as usize;
    let commands_size = read_u32(20)? as usize;
    let commands_end = header_size
        .checked_add(commands_size)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| "invalid Mach-O load-command range".to_string())?;
    let mut offset = header_size;
    for _ in 0..commands {
        let command = read_u32(offset)?;
        let size = read_u32(offset + 4)? as usize;
        if size < 8
            || offset
                .checked_add(size)
                .is_none_or(|end| end > commands_end)
        {
            return Err("invalid Mach-O load command".into());
        }
        if command == 0x1d {
            if size < 16 {
                return Err("invalid LC_CODE_SIGNATURE command".into());
            }
            return Ok(Some((
                offset,
                read_u32(offset + 8)? as usize,
                read_u32(offset + 12)? as usize,
            )));
        }
        offset += size;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_macho(signature: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0_u8; 48];
        bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&16_u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&0x1d_u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&16_u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&48_u32.to_le_bytes());
        bytes[44..48].copy_from_slice(&(signature.len() as u32).to_le_bytes());
        bytes.extend_from_slice(signature);
        bytes
    }

    #[test]
    fn signer_payload_does_not_change_code_identity() {
        assert_eq!(
            executable_identity_sha256(&signed_macho(b"adhoc")).unwrap(),
            executable_identity_sha256(&signed_macho(b"owner signature")).unwrap()
        );
    }

    #[test]
    fn ordinary_code_byte_changes_identity() {
        let first = signed_macho(b"signature");
        let mut changed = first.clone();
        changed[8] = 1;
        assert_ne!(
            executable_identity_sha256(&first).unwrap(),
            executable_identity_sha256(&changed).unwrap()
        );
    }
}

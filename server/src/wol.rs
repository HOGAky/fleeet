use anyhow::{Context, Result};
use std::net::UdpSocket;

pub fn parse_mac(mac: &str) -> Result<[u8; 6]> {
    let cleaned: String = mac.chars().filter(|ch| ch.is_ascii_hexdigit()).collect();
    if cleaned.len() != 12 {
        anyhow::bail!("invalid MAC address '{mac}'");
    }
    let mut bytes = [0u8; 6];
    for index in 0..6 {
        bytes[index] = u8::from_str_radix(&cleaned[index * 2..index * 2 + 2], 16)
            .context("invalid MAC address byte")?;
    }
    Ok(bytes)
}

pub fn build_magic_packet(mac: &[u8; 6]) -> Vec<u8> {
    let mut packet = vec![0xFF_u8; 6];
    for _ in 0..16 {
        packet.extend_from_slice(mac);
    }
    packet
}

pub fn send_magic_packet(mac: &str, broadcast: &str, port: u16) -> Result<()> {
    let mac_bytes = parse_mac(mac)?;
    // Broadcast-адрес должен быть валидным IPv4 и не совпадать с адресом хоста/unspecified:
    // иначе magic packet уходит никуда или, хуже, в произвольную точку сети.
    let broadcast_ip: std::net::Ipv4Addr = broadcast
        .parse()
        .with_context(|| format!("invalid WoL broadcast address '{broadcast}'"))?;
    if broadcast_ip.is_unspecified() || broadcast_ip.is_loopback() {
        anyhow::bail!("WoL broadcast address '{broadcast}' is not a broadcast address");
    }
    let packet = build_magic_packet(&mac_bytes);
    let socket = UdpSocket::bind("0.0.0.0:0").context("bind UDP socket")?;
    socket.set_broadcast(true).context("enable UDP broadcast")?;
    let target = format!("{}:{}", broadcast, port);
    socket
        .send_to(&packet, &target)
        .with_context(|| format!("send magic packet to {target}"))?;
    // Отправляем пакет дважды: повышает шанс доставки в сетях с потерями.
    let _ = socket.send_to(&packet, &target);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mac_formats() {
        assert_eq!(
            parse_mac("AA:BB:CC:DD:EE:FF").unwrap(),
            [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]
        );
        assert_eq!(
            parse_mac("aa-bb-cc-dd-ee-ff").unwrap(),
            [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]
        );
        assert!(parse_mac("zz").is_err());
    }

    #[test]
    fn builds_magic_packet_layout() {
        let mac = [1, 2, 3, 4, 5, 6];
        let packet = build_magic_packet(&mac);
        assert_eq!(packet.len(), 102);
        assert!(packet[..6].iter().all(|byte| *byte == 0xFF));
        assert_eq!(&packet[6..12], &mac);
        assert_eq!(&packet[96..102], &mac);
    }
}

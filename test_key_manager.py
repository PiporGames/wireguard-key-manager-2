import base64
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, call, patch

from config import load_config
from keyManager import WireGuardKeyManager
from storage import JsonStorage, StorageError
from wireguard import WireGuardSystem


class KeyManagerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        with patch.dict(os.environ, {}, clear=True):
            self.config = replace(load_config(root / ".env"), db_path=root / "peers.json", wg_config_dir=root)
        self.storage = JsonStorage(self.config.db_path)
        self.system = Mock(spec=WireGuardSystem)
        # Windows does not support fsync on directories; Linux uses the real call.
        if os.name == "nt":
            for name in ("storage.sync_directory", "keyManager.sync_directory"):
                sync = patch(name)
                sync.start()
                self.addCleanup(sync.stop)

    def seed(self):
        def key(value):
            return base64.b64encode(bytes([value]) * 32).decode()

        subnets = [
            {
                "id": name, "name": name, "cidr": f"10.{index}.0.0/16",
                "server_ip": f"10.{index}.0.1", "interface": f"wg{index}",
                "listen_port": 51820 + index, "endpoint_host": "vpn.example.com",
                "dns": f"10.{index}.0.1", "server_public_key": key(index),
                "allowed_subnet_ids": [name], "extra_allowed_ips": [],
            }
            for index, name in enumerate(("home", "work"))
        ]
        peer = {
            "name": "laptop", "subnet_id": "home", "ip": "10.0.0.2",
            "public_key": key(2), "private_key": key(3), "localip": "192.168.1.25",
        }
        self.storage.initialize()
        self.storage.save({"version": 2, "subnets": subnets, "keys": [peer]})
        return WireGuardKeyManager(self.config, self.storage, self.system), peer

    def test_missing_database_and_initialize_without_overwrite(self):
        with self.assertRaises(StorageError):
            self.storage.load()
        self.storage.initialize()
        with self.assertRaises(StorageError):
            self.storage.initialize()
        self.assertEqual(self.storage.load(), {"version": 2, "subnets": [], "keys": []})

    def test_rejected_subnet_edit_does_not_change_later_save(self):
        manager, _ = self.seed()
        with self.assertRaises(ValueError):
            manager.update_subnet("home", name="New Home", dns="invalid")
        manager.update_subnet("home", dns="10.0.0.3")
        self.assertEqual(self.storage.load()["subnets"][0]["name"], "home")

    def test_edit_peer_metadata_without_touching_wireguard(self):
        manager, peer = self.seed()
        result = manager.update_peer("laptop", new_name="work-laptop", localip="")
        saved = self.storage.load()["keys"][0]
        self.assertEqual(saved["private_key"], peer["private_key"])
        self.assertEqual(saved["name"], "work-laptop")
        self.assertNotIn("localip", saved)
        self.assertFalse(result["profiles_require_reexport"])
        self.system.set_peer.assert_not_called()

    def test_wake_requires_valid_saved_mac(self):
        manager, _ = self.seed()
        with self.assertRaises(ValueError):
            manager.update_peer("laptop", mac="bad")
        self.system.generate_keypair.return_value = (base64.b64encode(bytes(32)).decode(), base64.b64encode(b"x" * 32).decode())
        peer = manager.create_peer("pc", "home", mac="aa-bb-cc-dd-ee-ff")
        self.assertEqual(peer["mac"], "AA:BB:CC:DD:EE:FF")
        with patch("keyManager.socket.socket") as sock:
            manager.wake_peer("pc")
            sock.return_value.__enter__.return_value.sendto.assert_called_once_with(
                b"\xff" * 6 + bytes.fromhex("aabbccddeeff") * 16, ("255.255.255.255", 9)
            )
        manager.update_peer("pc", mac="")
        with self.assertRaises(ValueError):
            manager.wake_peer("pc")

    def test_keepalive_in_profiles_and_server(self):
        self.assertEqual(self.config.wg_persistent_keepalive, 5)
        env = self.config.db_path.parent / ".env"
        env.write_text("WG_PERSISTENT_KEEPALIVE=25\nWG_HEALTH_TIMEOUT=31\n", encoding="utf-8")
        with patch.dict(os.environ, {}, clear=True):
            self.config = load_config(env)
        manager, peer = self.seed()
        profile = manager.export_peer_text("laptop")
        self.assertIn("\nPersistentKeepalive = 25\n", profile.split("[Peer]")[1])
        name, encoded, activate = manager.export_peer_mod_base64("laptop").split("@")
        self.assertEqual((name, activate), ("laptop", "true"))
        self.assertIn(b"PersistentKeepalive = 25", base64.b64decode(encoded))
        with patch("time.monotonic", return_value=131):
            self.assertTrue(manager.health({("wg0", peer["public_key"]): 101})[0]["estado"])
            self.assertFalse(manager.health({("wg0", peer["public_key"]): 100})[0]["estado"])
        system = WireGuardSystem(self.config)
        with patch.object(system, "_run") as run:
            system.set_peer("wg0", peer["public_key"], peer["ip"])
            self.assertEqual(run.call_args_list[0].args[0][-2:], ["persistent-keepalive", "25"])

    def test_health_only_counts_recent_received_bytes(self):
        manager, peer = self.seed()
        system = WireGuardSystem(self.config)
        offline = [{"ip": peer["ip"], "estado": False}]
        with patch.object(system, "_run") as run, patch("time.monotonic") as clock:
            clock.return_value = 100
            run.return_value.stdout = f"wg0 {peer['public_key']} 100 0\n"
            rx, seen = system.sample_activity({}, {})
            self.assertEqual(manager.health(seen), offline)
            run.return_value.stdout = f"wg0 {peer['public_key']} 100 32\n"
            rx, seen = system.sample_activity(rx, seen)
            self.assertEqual(manager.health(seen), offline)
            run.return_value.stdout = f"wg0 {peer['public_key']} 132 32\n"
            rx, seen = system.sample_activity(rx, seen)
            clock.return_value = 110.99
            rx, seen = system.sample_activity(rx, seen)
            self.assertEqual(manager.health(seen), [{"ip": peer["ip"], "estado": True}])
            clock.return_value = 111
            self.assertEqual(manager.health(seen), offline)
            run.return_value.stdout = ""
            self.assertEqual(system.sample_activity(rx, seen), ({}, {}))

    def test_edit_peer_accepts_full_address_in_subnet(self):
        manager, peer = self.seed()
        result = manager.update_peer("laptop", ip="10.0.1.25", localip="192.168.1.26")
        self.assertTrue(result["profiles_require_reexport"])
        self.assertEqual(self.storage.load()["keys"][0], {**peer, "ip": "10.0.1.25", "localip": "192.168.1.26"})
        self.system.set_peer.assert_called_once_with("wg0", peer["public_key"], "10.0.1.25")
        self.assertFalse(self.storage.pending_path.exists())

    def test_failed_cross_subnet_move_restores_both_wireguard_snapshots(self):
        manager, peer = self.seed()
        source = "[Peer]\nEndpoint = 192.0.2.1:51820\n"
        destination = "[Interface]\nListenPort = 51821\n"
        self.system.live_config.side_effect = [source, destination]
        with patch.object(self.storage, "save", side_effect=StorageError("disk full")):
            with self.assertRaises(StorageError):
                manager.update_peer("laptop", subnet_id="work", ip="10.1.1.25")
        self.system.set_peer.assert_called_once_with("wg1", peer["public_key"], "10.1.1.25")
        self.system.remove_peer.assert_called_once_with("wg0", peer["public_key"])
        self.assertEqual(self.system.restore_peers.call_args_list, [call("wg1", destination), call("wg0", source)])
        self.assertEqual(self.storage.load()["keys"], [peer])
        self.assertEqual(manager.data["keys"], [peer])
        self.assertTrue(self.storage.pending_path.exists())

    def test_pending_change_blocks_writes_until_wireguard_matches(self):
        manager, _ = self.seed()
        self.storage.mark_pending(("wg0",))
        self.system.matches_database.side_effect = [False, True]
        with self.assertRaises(StorageError):
            manager.update_subnet("home", name="New Home")
        self.assertTrue(self.storage.pending_path.exists())
        manager.update_subnet("home", name="New Home")
        self.assertFalse(self.storage.pending_path.exists())
        self.assertEqual(self.storage.load()["subnets"][0]["name"], "New Home")


if __name__ == "__main__":
    unittest.main()

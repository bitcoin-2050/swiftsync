# Test data

`regtest-230-blocks.dat` holds the blocks 1 to 230 of a test chain (regtest) made by a node, and `regtest-230-undo.dat` the undo record that the node wrote for each. Both are lists: a size on four bytes, little-endian, then the block or the record, unchanged. Each record was found in the files of the node by its checksum, which covers the hash of the block before.

The last block is `6a8454b4df0c9149b7d1b08768f8f2c3713467e4e22905457712429d93faf33b`. The chain has 950 transactions, and 1,762 inputs that spend a P2WPKH coin.

| File | SHA-256 |
| --- | --- |
| `regtest-230-blocks.dat` | `411b69c7218d944840c05b8f7ce26b1858c078c99c5cf2f2029a18044080c99f` |
| `regtest-230-undo.dat` | `e380144848ba7afefdb091d9680e83557e46a3f8cc3c54a2f006b29e77e9c6c7` |

# Gas Griefing Vectors — Detailed Reference

## The 63/64 Gas Rule (EIP-150)

### How It Works

When contract A calls contract B, only 63/64 of remaining gas is forwarded. The remaining 1/64 is reserved for A to complete execution after B returns.

```
A has 1,000,000 gas remaining before calling B:
  Gas forwarded to B: 1,000,000 * 63/64 = 984,375
  Gas reserved for A:  1,000,000 * 1/64  = 15,625
```

### Exploitation

An attacker (often a relayer) can provide just enough gas so that:
1. The outer function has enough gas to complete (post-call operations)
2. The inner call runs out of gas and fails
3. The outer function doesn't check the inner call's success
4. State is permanently changed based on the "failed" call

```solidity
// VULNERABLE: Meta-transaction relayer
function relay(address target, bytes calldata data, uint256 gasLimit) external {
    (bool success, ) = target.call{gas: gasLimit}(data);
    // If attacker provides exactly enough gas:
    //   - relay() succeeds (marks tx as processed)
    //   - target.call fails (out of gas)
    //   - Meta-tx is "used" but never executed

    nonces[sender]++; // Nonce consumed regardless of success!
    // Can never be replayed — permanently lost meta-tx
}
```

### Safe Pattern

```solidity
function relay(address target, bytes calldata data, uint256 gasLimit) external {
    // Ensure enough gas for the call + post-call overhead.
    // A new sender's nonce is a new storage slot: 22,100 gas until 26 January 2027, 110,020 from then on
    require(gasleft() >= gasLimit * 64 / 63 + 150000, "Insufficient gas");

    (bool success, bytes memory result) = target.call{gas: gasLimit}(data);
    require(success, string(result)); // MUST check success

    nonces[sender]++;
}
```

---

## Gas Estimation for External Calls

### Formula

```
Required gas for caller = call_gas * 64/63 + post_call_operations

Where:
  call_gas = gas needed by the target function
  64/63 multiplier = accounts for EIP-150 reservation
  post_call_operations = gas for operations after the call returns
```

### Example

```
Target needs: 100,000 gas
Post-call operations: 10,000 gas (state updates, events)

Required gas = 100,000 * 64/63 + 10,000
             = 101,587 + 10,000
             = 111,587 gas minimum
```

---

## selfdestruct Force-Feeding

### Mechanism

```solidity
contract ForceSender {
    constructor(address target) payable {
        // selfdestruct sends ALL balance to target
        // Target's receive/fallback is NOT called
        // Target CANNOT refuse the ETH
        selfdestruct(payable(target));
    }
}

// Attack:
new ForceSender{value: 1 ether}(victimAddress);
// Victim now has extra 1 ETH in their balance
```

### Post-EIP-6780 (Dencun Upgrade)

EIP-6780 limits `selfdestruct` to only destroy contracts in the same transaction they were created. However:
- ETH is STILL transferred to the target even if the contract isn't destroyed
- Force-feeding ETH remains possible
- The restriction only affects storage clearing

### Vulnerable Patterns

```solidity
// VULNERABLE: Strict equality check
require(address(this).balance == expectedBalance, "Balance mismatch");
// Force-fed ETH permanently breaks this

// VULNERABLE: Assumes balance only changes via deposit()
function getExcessETH() public view returns (uint256) {
    return address(this).balance - totalDeposits;
    // Force-fed ETH creates "phantom excess"
}

// VULNERABLE: Refund calculation based on balance
function refundAll() external {
    uint256 perUser = address(this).balance / userCount;
    // Force-fed ETH inflates refund amount
}
```

### Safe Patterns

```solidity
// SAFE: Use internal accounting, not balance
uint256 public totalDeposits;

function deposit() external payable {
    totalDeposits += msg.value;
}

function getTotalFunds() public view returns (uint256) {
    return totalDeposits; // Not address(this).balance
}
```

---

## Timestamp Manipulation Vectors

### block.timestamp Properties

```
- Can be slightly manipulated by block proposers (~12 seconds on Ethereum)
- Always increases (never goes backward)
- Post-Merge: exactly 12 seconds per slot
- NOT suitable for precise timing (use block numbers for that)
```

### Griefing via Timestamp Reset

```solidity
// VULNERABLE: 1-wei deposit resets lock timer
function deposit() external payable {
    require(msg.value > 0);
    balances[msg.sender] += msg.value;
    lastDepositTime[msg.sender] = block.timestamp;
}

function withdraw() external {
    require(block.timestamp > lastDepositTime[msg.sender] + 30 days, "Locked");
    // Attacker: deposits 1 wei every 29 days → victim can never withdraw
    // (only if deposit can be made for other users)
}
```

### Griefing via Timestamp Dependence

```solidity
// VULNERABLE: Auction end time can be blocked
function bid() external payable {
    require(block.timestamp < auctionEnd, "Ended");
    // Block proposers can slightly delay including this transaction
    // to push it past auctionEnd
}
```

---

## Gas Limit Analysis

### How Much Gas One Call Can Have

| Limit | Ethereum | Other chains |
|-------|----------|--------------|
| One transaction | 16,777,216 gas ([EIP-7825](https://eips.ethereum.org/EIPS/eip-7825), since December 2025) | Look up whether the chain has a cap per transaction |
| One block | Higher, and it changes: `cast block latest --field gasLimit --rpc-url $RPC_URL` | The same command with an RPC address of that chain |

From 26 January 2027 an Ethereum transaction can have more than 16,777,216 gas. The part above it pays only for new state: new storage slots, new accounts and contract code ([EIP-8037](https://eips.ethereum.org/EIPS/eip-8037)).

### Gas Cost Estimation for Loops

Ethereum changes these costs on 26 January 2027 at 14:40 UTC (Glamsterdam: [EIP-8037](https://eips.ethereum.org/EIPS/eip-8037) and [EIP-8038](https://eips.ethereum.org/EIPS/eip-8038)). The test network Sepolia has had the new ones since 6 October 2026. Other chains set their own dates.

| Per iteration | Until 26 January 2027 | From then on |
|---------------|-----------------------|--------------|
| SLOAD (cold) | 2,100 gas | 2,100 gas |
| SLOAD (warm) | 100 gas | 100 gas |
| SSTORE (new slot, cold) | 22,100 gas | 110,020 gas |
| SSTORE (change a filled slot, cold) | 5,000 gas | 12,100 gas |
| External call (cold) | 2,600 gas + execution | 3,000 gas + execution |
| External call (warm) | 100 gas + execution | 100 gas + execution |

```
Example: an airdrop that sends an ERC-20 token to new holders in one loop
  (measured by QuillAudits on 22 December 2026, with Foundry and Geth)

  Gas of the transaction: 16,777,216
  Until 26 January 2027: 669 new holders
  From then on:          148 new holders

  With one holder more the call runs out of gas, and every payout in it is undone.
```

Measure a loop with both costs: `forge test --hardfork osaka` and `forge test --hardfork amsterdam` (Foundry 1.8.3 or newer).

---

## Economical Griefing Analysis

### Cost-Benefit for Attacker

```
Griefing ratio = (Victim's loss) / (Attacker's cost)

High ratio = Cheap to grief
  - Storage bloat: Create entries for pennies, cause permanent DoS
  - selfdestruct: Send 1 wei, break balance checks permanently
  - Timestamp reset: 1 wei deposit, reset lock for 30 days

Low ratio = Expensive to grief (less likely)
  - Block stuffing: Fill entire blocks, only delays by seconds/minutes
  - Gas price spiking: Temporary, costs attacker more than victim
```

### Detection Priority

```
Priority 1 (CRITICAL): Griefing ratio > 1000x
  - 1 wei attack causes permanent DoS
  - Minimal deposit blocks withdrawals forever
  - Force-fed ETH breaks invariant permanently

Priority 2 (HIGH): Griefing ratio > 100x
  - Small storage writes cause expensive iterations
  - Single contract deployment blocks batch operations
  - Minimal cost resets timing mechanisms

Priority 3 (MEDIUM): Griefing ratio > 10x
  - Moderate cost causes significant delays
  - Repeated small attacks compound over time
```

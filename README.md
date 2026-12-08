# Azure Cloud Hardening Lab (IaC)

This project demonstrates **Infrastructure as Code (IaC)** best practices for deploying secure cloud environments. I used **Terraform** to provision a hardened Azure network stack that follows the Principle of Least Privilege.

## Objective
- Build a secure Azure landing zone using Terraform.
- Restrict all inbound access to a single authorized public IP.
- Use managed identity and encrypted storage by default.
- Document evidence for a portfolio-ready deliverable.

## Architecture
**Resource Group:** `rg-hardening-lab-v2`  
**Region:** `southcentralus`  
**Resources:**
- Virtual Network: `vnet-hardening-lab` (10.0.0.0/16)
- Subnet: `snet-internal` (10.0.1.0/24)
- Network Security Group: `nsg-hardening-lab`
- Public IP: `pip-hardening-lab`
- Network Interface: `nic-hardening-lab`

## Security Controls Implemented
- **NSG Inbound Rules:** Only SSH (22) and RDP (3389) from `authorized_ip`.
- **Deny-All Inbound:** Explicit deny rule for every other inbound connection.
- **Least Privilege:** No open inbound ports beyond the single approved IP.
- **Managed Identity:** System-assigned identity enabled for VM access (no hardcoded credentials).
- **Disk Encryption:** Managed disk encryption at rest (Azure default for managed disks).

## Security Focus

- **Network Security Groups (NSG):** Only allows SSH/RDP traffic from a single authorized IP address.
- **Data Encryption:** All storage accounts and managed disks are configured with AES-256 encryption at rest.
- **Identity Management:** Managed Identities used for resource access (no hardcoded credentials).
- **Public IP Management:** Minimized public exposure by only assigning IPs where absolutely necessary.
- **Subnet Isolation:** Internal subnet is isolated from other network segments, providing additional defense in depth.

## Technologies
- **Azure** (Cloud Provider)
- **Terraform** (Infrastructure as Code)
- **HCL** (HashiCorp Configuration Language)
- **Azure CLI** (Authentication and resource management)

## Infrastructure Overview
1. **Virtual Network (VNet):** Isolated network segment.
2. **Subnet:** Secured with a strict Network Security Group.
3. **Virtual Machine:** Hardened Ubuntu instance.
4. **Encryption:** Managed Disk encryption enabled by default.

## How to Deploy
1. Install Terraform and Azure CLI on your local machine.
2. Authenticate with Azure CLI (`az login`).
3. Update `authorized_ip` in `variables.tf` with your public IP address.
4. Run `terraform init` to initialize the Terraform working directory.
5. Run `terraform plan` to preview the changes.
6. Run `terraform apply` to deploy the infrastructure.

## Notes on Azure Capacity
Azure capacity for low-cost VM sizes can be limited by region. If VM creation fails with `SkuNotAvailable`, the network hardening portion still deploys successfully and is fully documented below. This lab focuses on secure network design and least-privilege access, which are the core hardening objectives.

## Evidence (Screenshots)
All screenshots are stored in the `screenshots/` folder.

**1) Terraform plan (proposed resources)**  
Shows the intended infrastructure and security controls before deployment.
![Terraform plan](https://raw.githubusercontent.com/jacobdcook/Azure-Cloud-Hardening-Lab/main/screenshots/01-terraform-plan.png)

**2) Hardened infrastructure overview (resource group)**  
Proof of deployed resources in Azure after apply.
![Resource group overview](https://raw.githubusercontent.com/jacobdcook/Azure-Cloud-Hardening-Lab/main/screenshots/01-hardened-infrastructure-overview.png)

**3) NSG inbound rules (restricted to authorized IP)**  
Shows least-privilege rules plus deny-all inbound.
![NSG rules](https://raw.githubusercontent.com/jacobdcook/Azure-Cloud-Hardening-Lab/main/screenshots/02-hardened-nsg-rules.png)

**4) Subnet association with NSG**  
Confirms the subnet is protected by the NSG.
![Subnet association](https://raw.githubusercontent.com/jacobdcook/Azure-Cloud-Hardening-Lab/main/screenshots/03-subnet-security-association.png)

## Detection: Azure API Management admin-plane abuse (CVE-2026-139934)

CISA added CVE-2026-139934 to KEV on 2026-12-04: an incorrect-authorization bug that lets an unauthenticated caller run administrative and secrets-management operations on APIM Classic instances (CVSS 9.8). Patching does not undo stolen secrets, so `detections/apim/` hunts for what an attacker does with that access.

| Rule | Signal | ATT&CK |
|------|--------|--------|
| `apim_untrusted_secret_read` | `listSecrets` / `listValue` / `listKeys` / `generateToken` succeeded for a caller not on the admin allowlist, or from outside admin networks, or with a blank caller | T1555.006 |
| `apim_untrusted_admin_write` | users, subscriptions, backends, named values or policies written by an untrusted caller | T1098 |
| `apim_key_used_from_new_ip` | gateway call with a subscription key from an IP not seen for that key before the first untrusted secret read (24h window) | T1078.004 |
| `apim_admin_plane_takeover_chain` | secret read followed by a rogue write or key replay on the same service within 24h | critical |

Synthetic data only (`detections/apim/fixtures/apim_events.json`: attack on `apim-prod-classic`, plus admin, CI, failed-call and non-APIM noise). `apim_hunt.kql` is the same logic for Sentinel over `AzureActivity` and `ApiManagementGatewayLogs`.

```bash
python3 -m pytest -q tests
python3 detections/apim/detect_apim.py
```

## Detection: rogue Entra devices from device-code phishing

On 2026-12-03 Huntress reported [468 rogue device registrations across 305 organizations](https://www.huntress.com/blog/device-code-phishing-m365-registrations) during November. Victims approved a device code on the real Microsoft page, and the attacker used the token to register a fake Windows device. The Primary Refresh Token issued to that device can survive a password reset, so `detections/entra_device/` follows the device, not just the sign-in.

| Rule | Signal | ATT&CK |
|------|--------|--------|
| `entra_device_code_registration` (high) | device added within 60 minutes of the same user getting a device-code token for Device Registration Service | T1098.005 |
| `entra_toolkit_device_fingerprint` (medium) | `MH-` plus 16 hex device name, or a toolkit default Windows build with no hardware IDs | T1098.005 |
| `entra_rogue_device_signin` (high, critical after a password reset) | a flagged device signs in successfully | T1078.004 |

Containment: delete the rogue device, revoke sessions, and reset the password. A reset alone is not enough.

Limits: organizations that really do register devices with a device code will trigger the first rule. An attacker who registers more than 60 minutes after the sign-in and changes the device name and build avoids both device rules. All events are synthetic. `rogue_device_hunt.kql` is the Sentinel version; it has not been run against a live tenant.

```bash
python3 detections/entra_device/detect_rogue_device.py
```

## Lessons Learned
- Azure capacity constraints can block specific VM sizes by region.
- Network hardening can be validated independently of VM creation.
- Terraform state management is critical when retries and manual cleanup are required.

## Cleanup
When finished, remove all resources to avoid charges:
```bash
az group delete --name rg-hardening-lab-v2 --yes --no-wait
```

---
*This lab is one of my top portfolio projects focused on Cloud Security and Automation.*

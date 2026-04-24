const seedUsers = [
  {
    id: 1,
    name: "Priya Nair",
    email: "priya.nair@cognitoshield.io",
    password: "Shield@2026",
    knownDevices: ["Workstation-01", "VPN-Laptop-7", "iPhone-14"]
  },
  {
    id: 2,
    name: "Daniel Kim",
    email: "daniel.kim@cognitoshield.io",
    password: "Shield@2026",
    knownDevices: ["Workstation-04", "Android-22"]
  },
  {
    id: 3,
    name: "Sofia Patel",
    email: "sofia.patel@cognitoshield.io",
    password: "Shield@2026",
    knownDevices: ["MacBook-Pro-Sofia", "iPad-Air"]
  },
  {
    id: 4,
    name: "Marcus Reed",
    email: "marcus.reed@cognitoshield.io",
    password: "Shield@2026",
    knownDevices: ["ThinkPad-MR", "Surface-Go"]
  },
  {
    id: 5,
    name: "Elena Torres",
    email: "elena.torres@cognitoshield.io",
    password: "Shield@2026",
    knownDevices: ["Design-Station-2", "iPhone-15"]
  },
  {
    id: 6,
    name: "Arjun Shah",
    email: "arjun.shah@cognitoshield.io",
    password: "Shield@2026",
    knownDevices: ["Analyst-Rig-5", "Pixel-9"]
  }
];

const seedActivities = [
  { id: 1, user_id: 1, login_time: "2026-03-13T09:10:00", file_accessed: "team-roadmap-q2.pdf", data_transfer: 120, device: "Workstation-01" },
  { id: 2, user_id: 2, login_time: "2026-03-13T23:48:00", file_accessed: "customer-vault-export.csv", data_transfer: 6300, device: "Personal-USB-Bridge" },
  { id: 3, user_id: 3, login_time: "2026-03-14T08:12:00", file_accessed: "design-guidelines.fig", data_transfer: 86, device: "MacBook-Pro-Sofia" },
  { id: 4, user_id: 4, login_time: "2026-03-14T05:18:00", file_accessed: "finance-forecast.xlsx", data_transfer: 1400, device: "Unknown-Linux-Node" },
  { id: 5, user_id: 5, login_time: "2026-03-15T10:02:00", file_accessed: "campaign-assets.zip", data_transfer: 240, device: "Design-Station-2" },
  { id: 6, user_id: 6, login_time: "2026-03-15T21:42:00", file_accessed: "hr-onboarding.pdf", data_transfer: 520, device: "Pixel-9" },
  { id: 7, user_id: 2, login_time: "2026-03-16T01:11:00", file_accessed: "source-archive.tar", data_transfer: 8200, device: "Personal-MacBook" },
  { id: 8, user_id: 1, login_time: "2026-03-16T14:25:00", file_accessed: "incident-playbook.docx", data_transfer: 92, device: "VPN-Laptop-7" },
  { id: 9, user_id: 3, login_time: "2026-03-17T06:15:00", file_accessed: "customer-research.pdf", data_transfer: 780, device: "MacBook-Pro-Sofia" },
  { id: 10, user_id: 4, login_time: "2026-03-17T22:57:00", file_accessed: "payroll-master.csv", data_transfer: 4700, device: "Surface-Go" },
  { id: 11, user_id: 5, login_time: "2026-03-18T11:07:00", file_accessed: "brand-assets.zip", data_transfer: 64, device: "iPhone-15" },
  { id: 12, user_id: 6, login_time: "2026-03-18T04:46:00", file_accessed: "admin-access-keys.txt", data_transfer: 1500, device: "Unknown-Tablet" },
  { id: 13, user_id: 1, login_time: "2026-03-19T07:20:00", file_accessed: "threat-model-v3.pptx", data_transfer: 180, device: "Workstation-01" },
  { id: 14, user_id: 2, login_time: "2026-03-19T02:34:00", file_accessed: "finance-audit-backup.zip", data_transfer: 9600, device: "Personal-MacBook" },
  { id: 15, user_id: 3, login_time: "2026-03-19T09:52:00", file_accessed: "ux-research.mov", data_transfer: 320, device: "iPad-Air" },
  { id: 16, user_id: 4, login_time: "2026-03-19T12:03:00", file_accessed: "partner-contracts.docx", data_transfer: 450, device: "ThinkPad-MR" }
];

module.exports = {
  seedUsers,
  seedActivities
};

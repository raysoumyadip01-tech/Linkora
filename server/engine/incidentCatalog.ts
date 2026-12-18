import type {
  IncidentCategory,
  IncidentPlaybook,
  IncidentSeverity,
  IncidentStatus,
} from '../types/index.ts';

export const INCIDENT_WORKFLOW_STEPS: Array<{
  stepNumber: number;
  title: string;
  guidance: string;
}> = [
  {
    stepNumber: 1,
    title: 'Identify and report the incident',
    guidance:
      'Write down clearly what triggered your concern (suspicious email, unfamiliar sign-in alert, ransom note, or missing device) so nothing is overlooked.',
  },
  {
    stepNumber: 2,
    title: 'Record date, time, affected system, and evidence',
    guidance:
      'Capture the exact time noticed, affected account/device/URL, and any sender addresses or alert screenshots before messages disappear.',
  },
  {
    stepNumber: 3,
    title: 'Assess severity and potential impact',
    guidance:
      'Determine whether sensitive data, financial accounts, admin credentials, or customer information could be affected and set the severity accordingly.',
  },
  {
    stepNumber: 4,
    title: 'Contain the incident using safe recommended actions',
    guidance:
      'Stop active exposure safely—disconnect an infected device from Wi-Fi, revoke suspicious sessions, or freeze affected cards—without destroying forensic clues.',
  },
  {
    stepNumber: 5,
    title: 'Protect affected accounts and devices',
    guidance:
      'Change passwords from a clean trusted device, switch on app-based or hardware MFA, and check forwarding rules or connected OAuth apps.',
  },
  {
    stepNumber: 6,
    title: 'Preserve evidence without modifying or deleting it',
    guidance:
      'Export raw .eml headers, save log excerpts, and record timestamps accurately rather than forwarding edited messages or wiping devices prematurely.',
  },
  {
    stepNumber: 7,
    title: 'Recover affected services and accounts',
    guidance:
      'Restore clean data from verified offline backups, reinstall compromised software if needed, and confirm normal operation before resuming full access.',
  },
  {
    stepNumber: 8,
    title: 'Review what happened and prevent recurrence',
    guidance:
      'Document root cause, verify domain and link safety in the Cybersecurity Tools Lab, and brief family or team members so the same trick cannot succeed twice.',
  },
];

export const INCIDENT_PLAYBOOKS: Record<IncidentCategory, IncidentPlaybook> = {
  phishing_email: {
    category: 'phishing_email',
    label: 'Phishing or Suspicious Email',
    summary:
      'Deceptive message attempting to steal logins, payments, or trick recipients into trusting a spoofed sender.',
    safeContainmentActions: [
      'Do not click links, download attachments, or reply to the sender.',
      'If someone already entered credentials on a linked page, change that password immediately from a separate trusted device and revoke active sessions.',
      'Inspect email account settings for hidden inbox forwarding rules added by attackers.',
    ],
    evidenceToPreserve: [
      'Save the original email as an .eml file or record full From, Reply-To, Return-Path, and Authentication-Results headers.',
      'Note the exact time received and any domain names or phone numbers listed in the message.',
    ],
    escalationGuidance:
      'Report workplace phishing to your IT/security team immediately. If banking or tax details were entered, contact your bank fraud desk right away and report phishing to your email provider.',
  },
  malicious_link: {
    category: 'malicious_link',
    label: 'Suspicious Website or Malicious Link',
    summary:
      'Deceptive URL, lookalike login page, or QR destination encountered via message, search ad, or website.',
    safeContainmentActions: [
      'Close the browser tab without entering passwords, codes, or payment card information.',
      'If any file downloaded automatically, do not open it—delete it after recording its filename and check the device with built-in anti-malware.',
      'Clear browser site data/permissions if the site requested notifications or file access.',
    ],
    evidenceToPreserve: [
      'Record the exact URL or QR destination, where the link came from (SMS, social DM, ad), and any Linkora scan report PDF.',
    ],
    escalationGuidance:
      'Notify your IT team if the link appeared on a work device or targeted coworkers. Contact your bank if payment details were submitted on a deceptive checkout page.',
  },
  account_compromise: {
    category: 'account_compromise',
    label: 'Account Compromise',
    summary:
      'Confirmed or strongly suspected unauthorized access to an email, cloud, social, or financial account.',
    safeContainmentActions: [
      'Sign out all active sessions and revoke unfamiliar third-party OAuth/app integrations.',
      'Reset the password from a known clean device using a brand-new unique passphrase.',
      'Check recovery email, phone numbers, MFA devices, and forwarding filters for unauthorized additions.',
    ],
    evidenceToPreserve: [
      'Capture account login history (IP addresses, countries, timestamps, device types) before logs rotate.',
      'Save security alert emails showing password or MFA changes.',
    ],
    escalationGuidance:
      'Contact the service provider’s account recovery/fraud team immediately if locked out. Notify your IT security lead for work accounts, and alert financial institutions if the compromised email controls banking resets.',
  },
  malware_infection: {
    category: 'malware_infection',
    label: 'Malware Infection',
    summary:
      'Suspected malicious software, unauthorized remote access tool, browser extension hijack, or ransomware symptoms.',
    safeContainmentActions: [
      'Disconnect the affected computer or phone from Wi-Fi and Ethernet immediately to prevent spread or data exfiltration.',
      'Do not log into sensitive banking or password manager vaults from the suspected device.',
      'Do not pay ransom demands; use a separate clean device to change passwords and check backups.',
    ],
    evidenceToPreserve: [
      'Take photos of ransom notes, unexpected popups, or unfamiliar running processes instead of wiping the drive before IT review.',
      'Record which file, installer, or extension was opened just before symptoms began.',
    ],
    escalationGuidance:
      'Escalate immediately to your IT/security support team for managed devices. For ransomware or extortion affecting business systems, contact law enforcement / your national cybercrime reporting center.',
  },
  data_breach: {
    category: 'data_breach',
    label: 'Data Breach or Suspected Data Exposure',
    summary:
      'Accidental public exposure, leaked database/spreadsheet, unauthorized file sharing, or vendor breach notification.',
    safeContainmentActions: [
      'Remove public sharing links, rotate exposed API keys/tokens/passwords immediately, and restrict access permissions.',
      'Verify which exact records, personal data fields, or credentials were included in the exposure.',
    ],
    evidenceToPreserve: [
      'Export access logs showing who viewed, downloaded, or queried the exposed resource and timestamps.',
      'Keep copies of vendor breach notices or affected file inventories.',
    ],
    escalationGuidance:
      'Notify organizational leadership, legal counsel, or IT security immediately—many jurisdictions require timely breach notifications to regulators and affected individuals. Alert affected users if credentials or personal records were exposed.',
  },
  suspicious_login: {
    category: 'suspicious_login',
    label: 'Suspicious Login Activity',
    summary:
      'Unrecognized login location, unexpected MFA approval prompt ("MFA fatigue"), or impossible-travel alert.',
    safeContainmentActions: [
      'Deny any MFA push notification you did not personally initiate.',
      'Change your password immediately—if you received an MFA prompt, the attacker likely already has your password.',
      'Review and revoke unfamiliar browser sessions or API keys.',
    ],
    evidenceToPreserve: [
      'Record the timestamp, approximate location/IP from the login alert, and target application name.',
    ],
    escalationGuidance:
      'Report repeated MFA prompts or unfamiliar logins on corporate systems to IT right away so they can check for broader credential stuffing.',
  },
  lost_device: {
    category: 'lost_device',
    label: 'Lost or Stolen Device',
    summary:
      'Missing or stolen smartphone, laptop, tablet, or hardware security key containing signed-in sessions or work data.',
    safeContainmentActions: [
      'Use Find My / remote lock & erase through a trusted secondary device.',
      'Revoke active email, cloud storage, work VPN, and banking sessions associated with the missing device.',
      'Contact your mobile carrier to suspend the SIM/eSIM so SMS codes cannot be intercepted.',
    ],
    evidenceToPreserve: [
      'Record device serial number/IMEI, last known GPS timestamp, and list of accounts signed in on the device.',
    ],
    escalationGuidance:
      'Inform your IT team immediately if company email or files were synced. File a police report with the device serial/IMEI if stolen, and notify your mobile carrier and bank.',
  },
};

export const VALID_INCIDENT_CATEGORIES = new Set<string>(Object.keys(INCIDENT_PLAYBOOKS));
export const VALID_INCIDENT_SEVERITIES = new Set<IncidentSeverity>(['low', 'medium', 'high', 'critical']);
export const VALID_INCIDENT_STATUSES = new Set<IncidentStatus>([
  'reported',
  'investigating',
  'contained',
  'recovering',
  'resolved',
]);

export function sanitizeSingleLineText(value: unknown, maxLen: number): string {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

export function sanitizeMultilineText(value: unknown, maxLen: number): string {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim().slice(0, maxLen);
}

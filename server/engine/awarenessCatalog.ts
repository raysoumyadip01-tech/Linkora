import type {
  AwarenessQuizQuestion,
  AwarenessScenario,
  AwarenessTopic,
  AwarenessTopicId,
} from '../types/index.ts';

export const DAILY_CYBER_TIPS: Array<{ title: string; tip: string; category: string }> = [
  {
    title: 'Pause Before Clicking Urgent Links',
    tip: 'Urgent messages claiming your account will close in 2 hours are designed to override caution. Always navigate to your bank or service by typing its address yourself.',
    category: 'Phishing awareness',
  },
  {
    title: 'Check the Domain Right Before the First Slash',
    tip: 'In links like login-security.example.com/bank, the real site is example.com—not login-security. Always verify the base domain right before the first single slash.',
    category: 'Safe browsing',
  },
  {
    title: 'Prefer Authenticator Apps Over SMS Codes',
    tip: 'App-based codes and hardware security keys cannot be hijacked through SIM-swapping scams the way SMS text codes can.',
    category: 'Password & MFA safety',
  },
  {
    title: 'Inspect Physical QR Stickers Carefully',
    tip: 'Before scanning a QR code on a parking meter, poster, or table tent, check whether a sticker was pasted over the original print and preview the web address first.',
    category: 'QR code scams',
  },
  {
    title: 'Approve Only MFA Prompts You Just Triggered',
    tip: 'If a login approval prompt pops up on your phone while you are not signing in, tap Deny immediately and change your password—someone already has it.',
    category: 'Online banking safety',
  },
  {
    title: 'Never Run Unexpected Macro-Enabled Office Files',
    tip: 'Invoices or shipping notices arriving as .docm, .xlsm, .zip, or .html attachments often try to run hidden scripts. Verify through another channel before opening.',
    category: 'Email attachment safety',
  },
  {
    title: 'Keep One Offline Encrypted Backup',
    tip: 'Cloud sync folders copy deletions and ransomware encryption instantly. Keep a separate offline or immutable backup for photos and vital documents.',
    category: 'Ransomware awareness',
  },
];

export function getDailyCyberTip(date = new Date()) {
  const dayIndex = Math.floor(date.getTime() / (24 * 60 * 60 * 1000));
  return DAILY_CYBER_TIPS[Math.abs(dayIndex) % DAILY_CYBER_TIPS.length];
}

export const AWARENESS_TOPICS: AwarenessTopic[] = [
  {
    id: 'phishing',
    title: 'Phishing Awareness',
    shortDescription: 'Spot fake login messages pretending to come from banks, deliveries, or workplaces.',
    explanation:
      'Phishing uses disguised emails, text messages, or lookalike websites to trick people into handing over passwords, one-time codes, or card numbers.',
    realisticExample:
      'You receive an email titled "Action Needed: Mailbox Quota Full" linking to mail-upgrade-notice.example instead of your actual email provider.',
    warningSigns: [
      'Artificial urgency or threats of immediate account suspension',
      'Sender display name looks trusted, but the actual email domain differs',
      'Generic greetings or unusual spelling swaps like paypa1.example',
    ],
    whatToDo: [
      'Open a fresh browser tab and sign into the official site directly instead of using the link.',
      'Inspect links with Linkora before visiting unfamiliar addresses.',
    ],
    whatToAvoid: [
      'Do not enter passwords or MFA codes on pages reached from unexpected messages.',
      'Do not trust a caller or link simply because it knows your name or email address.',
    ],
    safetyChecklist: [
      'Check the actual sender email domain, not just the display name',
      'Verify urgent account alerts inside the official app or website',
      'Report suspicious work messages to IT rather than forwarding them casually',
    ],
    quiz: [
      {
        id: 'phish_q1',
        prompt: 'An email from "Billing Support" asks you to confirm your password within 1 hour at support-billing.verify-account.example. What is the safest first step?',
        options: [
          'Click the link quickly so your account stays open',
          'Ignore the link and visit the real company website directly in a new tab',
          'Reply to ask whether the email is legitimate',
        ],
        correctIndex: 1,
        explanation: 'Visiting the official website directly avoids lookalike domains completely and lets you verify real account notices safely.',
      },
      {
        id: 'phish_q2',
        prompt: 'Which clue most reliably reveals a lookalike phishing domain?',
        options: [
          'The brand logo appears at the top of the page',
          'The base domain before the first slash does not match the official company domain',
          'The email includes your real first name',
        ],
        correctIndex: 1,
        explanation: 'Scammers easily copy logos and scrape names, but they cannot register the official company domain itself.',
      },
    ],
  },
  {
    id: 'passwords_mfa',
    title: 'Password & MFA Safety',
    shortDescription: 'Build unique passphrases and pair them with strong multi-factor authentication.',
    explanation:
      'A strong password is long and unique to one account; multi-factor authentication (MFA) adds a second verification barrier so a leaked password alone is not enough.',
    realisticExample:
      'After a forum website suffers a breach, attackers test those leaked passwords against major email and bank accounts—only unique passwords and MFA block them.',
    warningSigns: [
      'Using one favorite password across shopping, social, and email accounts',
      'Password reminders written in plain notes or predictable birth-year patterns',
      'Unexpected password reset or MFA approval alerts you did not trigger',
    ],
    whatToDo: [
      'Use a password manager to generate 14+ character unique passphrases for every site.',
      'Turn on authenticator-app or hardware-key MFA on email, banking, and admin accounts.',
    ],
    whatToAvoid: [
      'Avoid approving surprise MFA prompts just to make notifications stop.',
      'Avoid reusing your primary email password anywhere else.',
    ],
    safetyChecklist: [
      'Unique password set on primary email account',
      'Authenticator app or hardware MFA enabled on vital logins',
      'Recovery codes backed up safely offline',
    ],
    quiz: [
      {
        id: 'pwd_q1',
        prompt: 'Why is reusing a strong password across multiple websites risky?',
        options: [
          'Browsers block reused passwords automatically',
          'If one site has a data breach, attackers try that same email and password everywhere else',
          'Passwords expire faster when reused',
        ],
        correctIndex: 1,
        explanation: 'Credential-stuffing tools automatically test leaked username/password pairs across banks, email, and shopping sites.',
      },
      {
        id: 'pwd_q2',
        prompt: 'Which MFA option offers the strongest resistance against SIM-swapping and phishing?',
        options: [
          'Security question ("First pet name")',
          'Hardware security key or authenticator app over SMS text',
          'Four-digit PIN sent via plain email',
        ],
        correctIndex: 1,
        explanation: 'FIDO2 hardware keys bind to the real website domain, and authenticator apps do not rely on vulnerable mobile carrier SMS routing.',
      },
    ],
  },
  {
    id: 'social_engineering',
    title: 'Social Engineering',
    shortDescription: 'Recognize psychological pressure, authority impersonation, and pretexting.',
    explanation:
      'Social engineering manipulates trust, fear, or helpfulness—convincing people to bypass normal verification steps for someone posing as a boss, technician, or relative.',
    realisticExample:
      'A message claiming to be your manager asks you to buy digital gift cards urgently for a client meeting while "currently in a noisy conference."',
    warningSigns: [
      'Requests to keep the transaction secret or skip normal approval channels',
      'Extreme urgency ("must happen before 3 PM") combined with unusual payment methods',
      'Caller pressures you to install remote-desktop software immediately',
    ],
    whatToDo: [
      'Verify unusual payment, payroll, or access requests through a known trusted phone number or in person.',
      'Slow down—legitimate teams respect security verification.',
    ],
    whatToAvoid: [
      'Never share one-time verification codes with anyone calling "from support."',
      'Never buy gift cards or send wire transfers based solely on an email or text.',
    ],
    safetyChecklist: [
      'Verify payment or bank-change requests via an out-of-band callback',
      'Treat "do not tell anyone" urgency as an immediate red flag',
      'Refuse remote screen-control sessions from unsolicited callers',
    ],
    quiz: [
      {
        id: 'soc_q1',
        prompt: 'An email using your director’s name asks you to secretly buy five gift cards and send the codes immediately. What should you do?',
        options: [
          'Reply to the email asking for the receipt limit',
          'Call or message your director using a trusted company directory contact before doing anything',
          'Send one code first to test if the email works',
        ],
        correctIndex: 1,
        explanation: 'Always confirm urgent financial requests out-of-band using a verified contact method, never by replying to the suspicious message.',
      },
      {
        id: 'soc_q2',
        prompt: 'Why do social engineers demand secrecy and extreme speed?',
        options: [
          'To stop you from checking with coworkers or noticing obvious flaws',
          'Because bank servers only accept wire transfers at noon',
          'To encrypt the conversation automatically',
        ],
        correctIndex: 0,
        explanation: 'Secrecy and rush prevent normal verification habits and peer checks that would expose the scam.',
      },
    ],
  },
  {
    id: 'safe_browsing',
    title: 'Safe Browsing',
    shortDescription: 'Verify addresses, spot misleading ads, and protect browser hygiene.',
    explanation:
      'Safe browsing means checking the real destination domain, watching HTTPS status, and avoiding deceptive download buttons or sponsored impersonation ads.',
    realisticExample:
      'Searching for a popular PDF editor displays a top sponsored ad leading to pdf-tool-download.example instead of the official software maker.',
    warningSigns: [
      'Browser "Not Secure" or invalid certificate warnings',
      'Multiple fake "Download" buttons on free converter or media sites',
      'Unexpected popups claiming your browser or computer is infected',
    ],
    whatToDo: [
      'Bookmark frequently used banking, government, and work portals.',
      'Keep your browser updated and run unfamiliar links through Linkora first.',
    ],
    whatToAvoid: [
      'Never click "Allow Notifications" on unfamiliar news or file-download sites.',
      'Never bypass browser TLS certificate warnings on sensitive logins.',
    ],
    safetyChecklist: [
      'Key banking and work sites accessed via trusted bookmarks',
      'Browser automatic updates turned on',
      'Browser extensions audited quarterly and unused ones removed',
    ],
    quiz: [
      {
        id: 'bro_q1',
        prompt: 'A full-screen browser page claims "Your PC has 4 viruses! Call support immediately." What is actually happening?',
        options: [
          'Your operating system automatically blocked a virus',
          'It is a deceptive scareware webpage trying to trick you into calling scammers',
          'Your internet router detected malware',
        ],
        correctIndex: 1,
        explanation: 'Websites cannot scan your computer for viruses; scareware popups try to panic you into calling fake tech support.',
      },
      {
        id: 'bro_q2',
        prompt: 'What does an expired or invalid TLS certificate warning mean?',
        options: [
          'The site has extra strong encryption enabled',
          'Your browser cannot verify the site’s identity or secure connection properly',
          'Your internet speed is temporarily throttled',
        ],
        correctIndex: 1,
        explanation: 'Invalid certificate warnings mean encryption or server identity cannot be trusted—never enter credentials there.',
      },
    ],
  },
  {
    id: 'qr_scams',
    title: 'QR Code Scams',
    shortDescription: 'Stay safe from tampered QR stickers and deceptive "quishing" links.',
    explanation:
      'Because humans cannot read a QR code by sight, attackers paste fake stickers over parking meters, menus, or mailers—or embed QR codes in phishing emails to bypass text filters.',
    realisticExample:
      'A tampered QR sticker on a street parking sign directs drivers to pay-city-park.example, capturing card details instead of the city app.',
    warningSigns: [
      'A QR sticker visibly placed over an existing printed sign',
      'Unsolicited emails forcing you to scan a QR code on your phone to "keep your account"',
      'Shortened or unfamiliar URLs shown in the camera link preview',
    ],
    whatToDo: [
      'Always read the domain preview before tapping a scanned QR link.',
      'Use Linkora’s QR Code Scanner to inspect suspicious QR images or camera targets first.',
    ],
    whatToAvoid: [
      'Avoid scanning QR codes from unsolicited emails, flyers, or tampered stickers.',
      'Never enter card numbers or logins without verifying the exact website domain.',
    ],
    safetyChecklist: [
      'Inspect physical QR signs for pasted-over stickers',
      'Preview the full URL before opening any QR link',
      'Prefer official parking or restaurant apps directly when paying',
    ],
    quiz: [
      {
        id: 'qr_q1',
        prompt: 'Why do scammers sometimes send a QR code inside an email instead of a normal clickable link?',
        options: [
          'QR codes load faster on slow Wi-Fi',
          'Email spam filters may miss links hidden inside images and push you onto an unmonitored personal phone',
          'QR codes automatically encrypt phishing websites',
        ],
        correctIndex: 1,
        explanation: 'QR images can slip past text link filters and move victims off protected work computers onto mobile phones.',
      },
      {
        id: 'qr_q2',
        prompt: 'What should you always check after scanning a public QR code?',
        options: [
          'How sharp the QR code squares look',
          'The full domain name displayed in the link preview before tapping through',
          'The phone battery percentage',
        ],
        correctIndex: 1,
        explanation: 'Checking the domain preview lets you spot deceptive lookalike domains before opening the webpage.',
      },
    ],
  },
  {
    id: 'email_attachments',
    title: 'Email Attachment Safety',
    shortDescription: 'Handle invoices, compressed archives, and office macros safely.',
    explanation:
      'Malicious attachments hide scripts or malware inside seemingly ordinary files such as fake invoices, zipped resumes, or HTML login attachments.',
    realisticExample:
      'An unexpected email arrives with "Remittance_Details.html" or "Invoice_8841.zip" claiming you were double-charged.',
    warningSigns: [
      'Unexpected .zip, .iso, .exe, .js, .vbs, .html, or macro-enabled (.docm, .xlsm) files',
      'Double extensions like "invoice.pdf.exe" or password-protected ZIP archives with the password written in the email',
      'Attachments asking you to "Enable Content / Macros" to view text',
    ],
    whatToDo: [
      'Verify unexpected attachments with the sender via a known phone number or separate message.',
      'Upload suspicious .eml files to Linkora’s Email Phishing Checker for safe inspection.',
    ],
    whatToAvoid: [
      'Never click "Enable Macros" on downloaded Office documents from outside sources.',
      'Never open unexpected HTML attachments—they often render offline phishing login forms.',
    ],
    safetyChecklist: [
      'Confirm unexpected invoices directly with known vendors',
      'Keep "Enable Macros" disabled for internet-downloaded files',
      'Avoid opening password-locked ZIPs sent by strangers',
    ],
    quiz: [
      {
        id: 'att_q1',
        prompt: 'Why do attackers put malware inside a password-protected ZIP and include the password in the email body?',
        options: [
          'To protect your privacy from your ISP',
          'To block automated email antivirus scanners from inspecting the archive contents',
          'To compress PDF files more tightly',
        ],
        correctIndex: 1,
        explanation: 'Encrypted ZIP archives prevent mail gateways from scanning inside before the recipient manually unlocks them.',
      },
      {
        id: 'att_q2',
        prompt: 'A downloaded Word invoice tells you "Click Enable Content to decrypt document text." What does this usually indicate?',
        options: [
          'Standard corporate formatting',
          'An attempt to run hidden macro code on your computer',
          'The file requires a faster internet connection',
        ],
        correctIndex: 1,
        explanation: 'Legitimate invoices do not require running Office macros just to show readable text.',
      },
    ],
  },
  {
    id: 'public_wifi',
    title: 'Public Wi-Fi Safety',
    shortDescription: 'Protect logins and data on airport, cafe, and hotel networks.',
    explanation:
      'Open or weakly secured public Wi-Fi networks make it easier for nearby attackers to set up lookalike "Evil Twin" hotspots or intercept unencrypted traffic.',
    realisticExample:
      'At an airport, you see two hotspots: "Airport_Guest_WiFi" and "Free_Airport_WiFi_5G" asking you to sign in with an email password.',
    warningSigns: [
      'Hotspots asking for your personal email, social, or bank credentials to get Wi-Fi access',
      'Sudden browser certificate warnings right after joining a cafe network',
      'Unexpected prompts to install a "network helper certificate" or software update',
    ],
    whatToDo: [
      'Use mobile cellular data or your phone’s personal hotspot for banking and sensitive work.',
      'Disable automatic joining to open Wi-Fi networks and turn on HTTPS-Only mode in your browser.',
    ],
    whatToAvoid: [
      'Never install unknown configuration profiles or updates popped up by captive Wi-Fi portals.',
      'Avoid accessing unencrypted HTTP websites on shared networks.',
    ],
    safetyChecklist: [
      'Use cellular hotspot for banking or admin logins away from home',
      'Auto-join open Wi-Fi turned off on phones and laptops',
      'Device firewall turned on when traveling',
    ],
    quiz: [
      {
        id: 'wifi_q1',
        prompt: 'A cafe Wi-Fi login screen asks you to install a software update before connecting to the internet. What should you do?',
        options: [
          'Install it quickly so Wi-Fi works',
          'Disconnect immediately and use mobile data or verify with staff—real Wi-Fi portals do not push software installers',
          'Temporarily disable your firewall and retry',
        ],
        correctIndex: 1,
        explanation: 'Captive portals only show simple sign-in terms; software installer prompts on public Wi-Fi are a classic trap.',
      },
      {
        id: 'wifi_q2',
        prompt: 'Which connection choice is safest when checking your bank balance at an airport?',
        options: [
          'Open unencrypted airport Wi-Fi',
          'Your phone’s own mobile data or personal hotspot',
          'A random free hotspot with the strongest signal',
        ],
        correctIndex: 1,
        explanation: 'Cellular connections and personal hotspots avoid shared local network risks.',
      },
    ],
  },
  {
    id: 'mobile_security',
    title: 'Mobile Security',
    shortDescription: 'Defend smartphones from malicious apps, smishing texts, and SIM swaps.',
    explanation:
      'Phones hold banking apps, password managers, authenticator codes, and messages—making them prime targets for malicious sideloaded apps and SMS phishing ("smishing").',
    realisticExample:
      'A text message claims a parcel failed delivery with a short link leading to a fake courier form asking for a tiny "redelivery fee" and card info.',
    warningSigns: [
      'Apps requesting accessibility, SMS, or device-admin permissions unrelated to their purpose (like a flashlight reading texts)',
      'Sideloaded APK/installer links sent over messaging apps',
      'Sudden loss of cellular signal ("No Service") followed by account alerts',
    ],
    whatToDo: [
      'Install apps strictly from official stores and review app permissions regularly.',
      'Set a strong device passcode, enable automatic OS updates, and add a carrier SIM/port-out PIN.',
    ],
    whatToAvoid: [
      'Do not install APKs or unknown configuration profiles sent via chat or SMS.',
      'Do not leave sensitive lock-screen notification previews visible when the phone is locked.',
    ],
    safetyChecklist: [
      'Official app stores only—sideloading disabled',
      'Automatic iOS/Android security patches active',
      'Carrier account PIN / port freeze enabled against SIM swapping',
    ],
    quiz: [
      {
        id: 'mob_q1',
        prompt: 'Why is a calculator app asking for permission to read SMS messages and Accessibility controls suspicious?',
        options: [
          'Calculators need SMS access to update currency rates',
          'Those permissions are unnecessary and allow malicious apps to steal MFA codes and control your screen',
          'All mobile apps require Accessibility permissions',
        ],
        correctIndex: 1,
        explanation: 'Malicious mobile apps abuse SMS and Accessibility permissions to intercept one-time passcodes and manipulate banking apps.',
      },
      {
        id: 'mob_q2',
        prompt: 'What could sudden unexplained "No Service" on your phone alongside password reset alerts indicate?',
        options: [
          'A routine battery saving mode',
          'Possible SIM-swap attack transferring your phone number to an attacker’s SIM',
          'Your screen brightness is too low',
        ],
        correctIndex: 1,
        explanation: 'If someone transfers your mobile number to another SIM, your phone drops signal while they receive SMS codes. Call your carrier immediately.',
      },
    ],
  },
  {
    id: 'online_banking',
    title: 'Online Banking Safety',
    shortDescription: 'Verify payment alerts, protect cards, and spot fraud impersonators.',
    explanation:
      'Financial fraud combines fake bank alerts, urgent fraud-desk phone calls, and deceptive payment links to obtain card details or persuade victims to transfer money themselves.',
    realisticExample:
      'A caller spoofing your bank’s helpline number claims fraud occurred and tells you to move money to a "safe holding account" or read back an SMS verification code.',
    warningSigns: [
      'Anyone claiming to be from your bank asking for your PIN, full password, or one-time verification code',
      'Pressure to transfer money to a "safe account" to stop fraud',
      'Payment links sent outside your bank’s official app',
    ],
    whatToDo: [
      'Hang up and call the number printed on the back of your physical bank card or inside your banking app.',
      'Turn on instant transaction push notifications and low balance/transfer alerts.',
    ],
    whatToAvoid: [
      'Never read one-time passcodes aloud to inbound callers—real bank staff never ask for them.',
      'Never trust caller ID alone; phone numbers can be spoofed.',
    ],
    safetyChecklist: [
      'Instant card/transfer push alerts turned on',
      'Separate, unique passphrase + MFA protecting banking and primary email',
      'Verify any bank call by hanging up and dialing the card-back number',
    ],
    quiz: [
      {
        id: 'bank_q1',
        prompt: 'An inbound caller displaying your bank’s real phone number asks you to read back a 6-digit SMS code to cancel a fake charge. What should you do?',
        options: [
          'Share the code because caller ID matched the bank',
          'Refuse, hang up, and call the number printed on the back of your bank card',
          'Give only the first three digits of the code',
        ],
        correctIndex: 1,
        explanation: 'Caller ID can be spoofed. Real banks never ask for one-time codes or ask you to move funds to a "safe account."',
      },
      {
        id: 'bank_q2',
        prompt: 'Why is securing your primary email account critical to online banking safety?',
        options: [
          'Email accounts store your credit score',
          'Anyone controlling your email can often intercept password resets and financial statements',
          'Banks require email passwords to match card PINs',
        ],
        correctIndex: 1,
        explanation: 'Email is the recovery hub for almost every online account, including financial alerts and password resets.',
      },
    ],
  },
  {
    id: 'ai_deepfakes',
    title: 'AI-Generated Scams & Deepfakes',
    shortDescription: 'Defend against voice cloning, synthetic video calls, and AI-crafted phishing.',
    explanation:
      'Modern scammers use generative AI to write flawless phishing emails in any language and clone voices or faces from short public social media clips.',
    realisticExample:
      'You receive a frantic voicemail sounding just like a family member saying they lost their wallet abroad and need immediate payment via crypto or gift cards.',
    warningSigns: [
      'Polished phishing messages with zero grammar mistakes yet suspicious domains or urgent payment requests',
      'Short voice notes or video calls citing emergencies while refusing normal follow-up verification',
      'Celebrity or executive video endorsements promoting guaranteed crypto or investment returns',
    ],
    whatToDo: [
      'Agree on a private family or team "safe word" or verification question for emergency money/access requests.',
      'Hang up and call the person back on their regular saved contact number.',
    ],
    whatToAvoid: [
      'Do not rely solely on how familiar a voice sounds during a rushed payment request.',
      'Do not send cryptocurrency or irreversible transfers under time pressure.',
    ],
    safetyChecklist: [
      'Establish a family/team verification codeword for emergencies',
      'Verify voice/video payment instructions via a second independent channel',
      'Limit public audio/video oversharing on social profiles',
    ],
    quiz: [
      {
        id: 'ai_q1',
        prompt: 'Since AI can write fluent, error-free emails, what old phishing rule no longer works reliably?',
        options: [
          'Checking the actual domain name of links and senders',
          'Assuming any email with good spelling and polite grammar is genuine',
          'Enabling MFA on sensitive accounts',
        ],
        correctIndex: 1,
        explanation: 'Good spelling no longer proves legitimacy. Always check domains, verify out-of-band, and inspect requests skeptically.',
      },
      {
        id: 'ai_q2',
        prompt: 'What is the most reliable defense against an AI voice-cloned emergency call?',
        options: [
          'Listening closely for background static',
          'Calling the person back on their saved number or asking a pre-agreed family/team verification question',
          'Asking the caller to speak louder',
        ],
        correctIndex: 1,
        explanation: 'Independent callback to a known number or a pre-agreed private safe word defeats voice cloning immediately.',
      },
    ],
  },
  {
    id: 'data_privacy',
    title: 'Data Privacy',
    shortDescription: 'Minimize personal exposure, manage app permissions, and protect sensitive records.',
    explanation:
      'Every extra piece of personal data shared publicly—birthdays, home addresses, phone numbers, travel schedules—helps attackers craft convincing scams or answer security questions.',
    realisticExample:
      'Public social media posts showing a new employee badge or travel boarding pass expose company badge design, full name, and booking code.',
    warningSigns: [
      'Apps or quizzes collecting full birthdates, mother’s maiden name, or contact lists unnecessarily',
      'Old third-party apps still holding OAuth read/write access to your email or cloud drive',
      'Documents containing IDs or financial info shared via open "Anyone with the link" permissions',
    ],
    whatToDo: [
      'Audit connected third-party apps in Google, Microsoft, and social accounts every few months.',
      'Use privacy-conscious sharing settings ("Specific people only") on cloud documents.',
    ],
    whatToAvoid: [
      'Avoid posting photos of ID cards, tickets, keys, or home details publicly.',
      'Avoid answering social-media "fun security question" memes (first car, street you grew up on).',
    ],
    safetyChecklist: [
      'Review and revoke unused third-party OAuth app permissions',
      'Set social profiles and location sharing to private/minimal',
      'Use non-guessable fake or vault-stored answers where legacy security questions are forced',
    ],
    quiz: [
      {
        id: 'priv_q1',
        prompt: 'Why should you periodically remove old third-party apps connected to your email or cloud storage?',
        options: [
          'Connected apps slow down Wi-Fi bandwidth permanently',
          'Unused third-party apps often keep active OAuth permissions even years after you stop using them',
          'Cloud providers delete emails automatically when apps connect',
        ],
        correctIndex: 1,
        explanation: 'If an old third-party integration is later breached or sold, lingering permissions can expose your mailbox or drive.',
      },
      {
        id: 'priv_q2',
        prompt: 'Which cloud document permission is safest when sharing sensitive team files?',
        options: [
          'Anyone on the internet with the link can edit',
          'Restricted strictly to named verified recipient accounts with expiration if temporary',
          'Public folder indexed by search',
        ],
        correctIndex: 1,
        explanation: 'Named-recipient access prevents leaked URLs from exposing private files to anyone else.',
      },
    ],
  },
  {
    id: 'ransomware',
    title: 'Ransomware Awareness',
    shortDescription: 'Prevent file-locking extortion and prepare recoverable backups.',
    explanation:
      'Ransomware encrypts personal or business files and demands payment to unlock them—often entering through phishing attachments, exposed remote desktop access, or unpatched software.',
    realisticExample:
      'A small business exposes Remote Desktop (RDP) directly to the internet with a weak password; attackers log in overnight, encrypt shared folders, and leave a ransom note.',
    warningSigns: [
      'Files suddenly renamed with unfamiliar extensions and ransom text files appearing in folders',
      'Security software or Windows Defender unexpectedly disabled',
      'Multiple devices slowing down or failing simultaneously with identical file errors',
    ],
    whatToDo: [
      'Maintain offline or immutable backups tested regularly so recovery does not depend on paying attackers.',
      'Disconnect a suspected infected machine from the network immediately to stop lateral spread.',
    ],
    whatToAvoid: [
      'Do not expose Remote Desktop (RDP) or admin tools directly to the open internet without VPN + MFA.',
      'Do not pay ransoms automatically—payment offers no guarantee of intact decryption and funds further attacks.',
    ],
    safetyChecklist: [
      '3-2-1 backups maintained with one offline/immutable copy',
      'OS, browsers, and network appliances patched regularly',
      'Remote admin access protected behind VPN and MFA',
    ],
    quiz: [
      {
        id: 'ran_q1',
        prompt: 'What is the single most effective protection ensuring you can recover files after ransomware without paying?',
        options: [
          'Keeping an extra copy in the same computer’s Documents folder',
          'Maintained, tested offline or immutable backups isolated from live systems',
          'Renaming important files with secret names',
        ],
        correctIndex: 1,
        explanation: 'Isolated offline or immutable backups cannot be encrypted by ransomware running on your workstation or network share.',
      },
      {
        id: 'ran_q2',
        prompt: 'If a computer starts encrypting files and showing a ransom note, what is the safest immediate action?',
        options: [
          'Unplug network cables / turn off Wi-Fi immediately and isolate the device',
          'Copy your backups onto a USB stick plugged into that infected computer',
          'Reboot repeatedly while staying connected to the office network',
        ],
        correctIndex: 0,
        explanation: 'Disconnecting the device stops ransomware from spreading across shared network drives or attached backup USB drives.',
      },
    ],
  },
];

export const AWARENESS_SCENARIOS: AwarenessScenario[] = [
  {
    id: 'scn_ceo_giftcard',
    title: 'Urgent Executive Request',
    context: 'Tuesday 4:40 PM — You receive an email with your manager’s display name from manager-desk-mail.example.',
    prompt: 'The message reads: "Stuck in a board call, need 4 digital gift cards sent in 15 mins for client appreciation. Keep this quiet so it stays a surprise." What do you do?',
    choices: [
      {
        id: 'a',
        label: 'Reply to the email asking which store brand to buy so you act quickly',
        isSafe: false,
        feedback: 'Replying keeps you communicating directly with the attacker, who will pressure you even harder.',
      },
      {
        id: 'b',
        label: 'Verify through your manager’s saved phone number or internal workplace chat without replying',
        isSafe: true,
        feedback: 'Safe choice. Lookalike external email addresses + urgency + secrecy ("keep this quiet") are classic impersonation hallmarks.',
      },
      {
        id: 'c',
        label: 'Purchase one card first to verify if the request is real',
        isSafe: false,
        feedback: 'Sending even one card gives away real funds to scammers.',
      },
    ],
  },
  {
    id: 'scn_mfa_fatigue',
    title: 'Midnight Login Approval Popup',
    context: '11:52 PM — You are asleep when your phone buzzes twice with MFA login prompts for your email account.',
    prompt: 'You did not open your email or enter your password anywhere tonight. What should you do?',
    choices: [
      {
        id: 'a',
        label: 'Tap Approve once so the alerts stop buzzing',
        isSafe: false,
        feedback: 'Dangerous—an attacker already has your password and is waiting for you to tap Approve (MFA fatigue attack).',
      },
      {
        id: 'b',
        label: 'Tap Deny, immediately open your account security settings, change your password, and sign out all sessions',
        isSafe: true,
        feedback: 'Correct. Unrequested MFA prompts mean your password was likely guessed or leaked and must be rotated immediately.',
      },
      {
        id: 'c',
        label: 'Ignore the prompt and check again next week',
        isSafe: false,
        feedback: 'Leaving a compromised password active lets attackers keep trying or target connected services.',
      },
    ],
  },
  {
    id: 'scn_qr_meter',
    title: 'Parking Meter QR Sticker',
    context: 'You scan a QR sticker at a busy downtown lot. Your phone previews: https://city-park-pay.verify-fee.example/pay',
    prompt: 'Notice the domain ends in verify-fee.example rather than the city’s official portal. What is the safest move?',
    choices: [
      {
        id: 'a',
        label: 'Open the link anyway since it uses HTTPS',
        isSafe: false,
        feedback: 'HTTPS only encrypts your connection to that server—scammers also use free HTTPS certificates on phishing domains.',
      },
      {
        id: 'b',
        label: 'Do not open it; pay via the official city parking app, machine card slot, or inspect the sticker closely',
        isSafe: true,
        feedback: 'Smart response. Reading the base domain caught a tampered QR sticker before entering payment card details.',
      },
    ],
  },
  {
    id: 'scn_oauth_consent',
    title: 'Free PDF Converter Access Prompt',
    context: 'A free online file converter asks you to "Sign in with Email" and requests permission to "Read, compose, and delete all emails."',
    prompt: 'You only wanted to convert a 1-page resume to PDF. How should you proceed?',
    choices: [
      {
        id: 'a',
        label: 'Cancel immediately—a PDF tool has no reason to read or delete emails',
        isSafe: true,
        feedback: 'Exact right instinct. Over-scoped OAuth permissions let malicious apps harvest sensitive mail or send spam from your real account.',
      },
      {
        id: 'b',
        label: 'Allow permission temporarily and hope it stays safe',
        isSafe: false,
        feedback: 'Even temporary full-mailbox access lets scripts scrape resets, contacts, and sensitive messages within seconds.',
      },
    ],
  },
  {
    id: 'scn_deepfake_call',
    title: 'Voice-Cloned Emergency Call',
    context: 'A call from an unknown number plays a distressed voice sounding like your sibling asking for an urgent bank transfer.',
    prompt: 'They insist you stay on the line and send funds immediately without calling anyone else. What should you do?',
    choices: [
      {
        id: 'a',
        label: 'Hang up and call your sibling back on their regular saved phone number (or ask your pre-agreed safe word)',
        isSafe: true,
        feedback: 'Correct. AI voice clones can mimic tone from short public videos, so independent callback verification stops the scam cold.',
      },
      {
        id: 'b',
        label: 'Send half the amount right away because the voice sounds identical',
        isSafe: false,
        feedback: 'Modern AI voice synthesis makes sound-alike impersonation convincing; never transfer money without out-of-band verification.',
      },
    ],
  },
];

const TOPIC_MAP = new Map<AwarenessTopicId, AwarenessTopic>(AWARENESS_TOPICS.map((t) => [t.id, t]));
const SCENARIO_MAP = new Map<string, AwarenessScenario>(AWARENESS_SCENARIOS.map((s) => [s.id, s]));

export function getAwarenessTopicById(topicId: string): AwarenessTopic | undefined {
  return TOPIC_MAP.get(topicId as AwarenessTopicId);
}

export function getAwarenessScenarioById(scenarioId: string): AwarenessScenario | undefined {
  return SCENARIO_MAP.get(scenarioId);
}

export function gradeTopicQuiz(
  topic: AwarenessTopic,
  submittedAnswers: Record<string, number>
): {
  score: number;
  total: number;
  passed: boolean;
  questionFeedback: Array<{
    questionId: string;
    selectedIndex: number;
    correctIndex: number;
    isCorrect: boolean;
    explanation: string;
  }>;
} {
  let score = 0;
  const questionFeedback = topic.quiz.map((q: AwarenessQuizQuestion) => {
    const selectedIndex =
      typeof submittedAnswers[q.id] === 'number' ? submittedAnswers[q.id] : -1;
    const isCorrect = selectedIndex === q.correctIndex;
    if (isCorrect) score += 1;
    return {
      questionId: q.id,
      selectedIndex,
      correctIndex: q.correctIndex,
      isCorrect,
      explanation: q.explanation,
    };
  });

  const total = topic.quiz.length;
  const passed = total > 0 && score >= Math.ceil(total * 0.5);

  return {
    score,
    total,
    passed,
    questionFeedback,
  };
}

import jsPDF from 'jspdf';
import type { ScanResultPayload } from '../../server/types/index.ts';

export function generatePdfReport(scan: ScanResultPayload) {
  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'mm',
    format: 'a4',
  });

  const pageWidth = doc.internal.pageSize.getWidth();
  let y = 18;

  // Header Bar (#76543B Coffee Brown)
  doc.setFillColor(118, 84, 59);
  doc.rect(0, 0, pageWidth, 24, 'F');

  doc.setTextColor(255, 252, 246);
  doc.setFontSize(16);
  doc.setFont('helvetica', 'bold');
  doc.text('Linkora — Security Report', 14, 12);

  doc.setFontSize(9);
  doc.setFont('helvetica', 'normal');
  doc.setTextColor(245, 239, 228);
  doc.text('Stop. Scan. Stay Safe.', 14, 18);

  y = 32;

  // Metadata Box
  doc.setDrawColor(230, 216, 198);
  doc.setFillColor(255, 252, 246);
  doc.rect(14, y, pageWidth - 28, 28, 'FD');

  doc.setTextColor(56, 41, 31);
  doc.setFontSize(9);
  doc.setFont('helvetica', 'bold');
  doc.text('CHECK SUMMARY', 18, y + 7);

  doc.setFont('helvetica', 'normal');
  doc.text(`Scan ID: ${scan.id.slice(0, 12)}`, 18, y + 13);
  doc.text(`Date: ${new Date(scan.timestamp).toUTCString()}`, 18, y + 19);

  if (typeof scan.riskScore === 'number') {
    doc.text(`Risk Score: ${scan.riskScore}/100 (${scan.riskCategory || 'Evaluated'})`, 18, y + 25);
  } else if (scan.riskCategory) {
    doc.text(`Risk Category: ${scan.riskCategory}`, 18, y + 25);
  }

  const safeTargetText = doc.splitTextToSize(`Target: ${scan.sanitizedInput}`, 85);
  doc.text(safeTargetText, 108, y + 13);

  y += 35;

  // Verdict Banner
  let verdictColor: [number, number, number] = [118, 84, 59];
  if (scan.verdict === 'MALICIOUS') verdictColor = [153, 27, 27];
  else if (scan.verdict === 'SUSPICIOUS') verdictColor = [146, 64, 14];
  else if (scan.verdict === 'LIKELY SAFE') verdictColor = [22, 101, 52];

  doc.setFillColor(verdictColor[0], verdictColor[1], verdictColor[2]);
  doc.rect(14, y, pageWidth - 28, 12, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFontSize(11);
  doc.setFont('helvetica', 'bold');
  const scoreBannerSuffix =
    typeof scan.riskScore === 'number' ? `  |  SCORE: ${scan.riskScore}/100 (${scan.riskCategory})` : '';
  doc.text(`ASSESSMENT: ${scan.verdict}${scoreBannerSuffix}`, 18, y + 8);

  y += 19;

  const renderSection = (title: string, content: string) => {
    if (y > 252) return;
    doc.setTextColor(56, 41, 31);
    doc.setFontSize(9.5);
    doc.setFont('helvetica', 'bold');
    doc.text(title, 14, y);
    y += 5;

    doc.setFont('helvetica', 'normal');
    doc.setTextColor(111, 90, 75);
    const lines = doc.splitTextToSize(content, pageWidth - 28);
    doc.text(lines, 14, y);
    y += lines.length * 4.3 + 4;
  };

  renderSection('Overall Security Assessment', scan.explanation.overallAssessment);
  renderSection('Why This Result Was Produced', scan.explanation.whyProduced);
  renderSection('Recommended Next Action', scan.explanation.recommendedAction);

  if (scan.websiteSecurity) {
    const ws = scan.websiteSecurity;
    const detectedHeaders = ws.headers.filter((h) => h.status === 'detected').length;
    const summaryText = `HTTPS: ${ws.tlsHttps.httpsUsed ? 'Yes' : 'No'} | TLS Valid: ${
      ws.tlsHttps.tlsValid ? 'Yes' : 'No'
    } | HTTP Security Headers: ${detectedHeaders}/${ws.headers.length} detected | Observable Cookies: ${
      ws.cookies.inspected ? ws.cookies.cookieCount : 'Not checked'
    }`;
    renderSection('Website Security Analysis', summaryText);
  }

  renderSection('Verification Limitations', scan.explanation.verificationLimitations);

  // Main Findings
  if (y < 252) {
    doc.setTextColor(56, 41, 31);
    doc.setFontSize(10);
    doc.setFont('helvetica', 'bold');
    doc.text('Main Findings', 14, y);
    y += 5.5;

    doc.setFontSize(8.5);
    for (const check of scan.checks.slice(0, 7)) {
      if (y > 262) break;
      const statusLabel = `[${check.status === 'unavailable' ? 'NOT CHECKED' : check.status.toUpperCase()}]`;
      doc.setFont('helvetica', 'bold');
      if (check.status === 'failed') doc.setTextColor(153, 27, 27);
      else if (check.status === 'warning') doc.setTextColor(146, 64, 14);
      else if (check.status === 'passed') doc.setTextColor(22, 101, 52);
      else doc.setTextColor(111, 90, 75);

      doc.text(statusLabel, 14, y);

      doc.setTextColor(56, 41, 31);
      doc.text(check.title, 38, y);

      doc.setFont('helvetica', 'normal');
      doc.setTextColor(111, 90, 75);
      const summaryLines = doc.splitTextToSize(check.summary, pageWidth - 46);
      doc.text(summaryLines, 38, y + 4);
      y += summaryLines.length * 4 + 3.5;
    }
  }

  doc.setDrawColor(230, 216, 198);
  doc.line(14, 275, pageWidth - 14, 275);

  doc.setFontSize(7.5);
  doc.setTextColor(111, 90, 75);
  doc.setFont('helvetica', 'italic');
  doc.text(
    'Linkora reports reflect observable threat intelligence and configuration checks at the time of inspection. No tool guarantees complete protection.',
    14,
    280,
    { maxWidth: pageWidth - 28 }
  );

  doc.save(`Linkora_${scan.scanType}_${scan.id.slice(0, 8)}.pdf`);
}

export function generateIncidentPdfReport(
  incident: import('../../server/types/index.ts').IncidentRecord,
  playbookLabel: string,
  escalationGuidance: string,
  workflowSteps: Array<{ stepNumber: number; title: string }>
) {
  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'mm',
    format: 'a4',
  });

  const pageWidth = doc.internal.pageSize.getWidth();
  let y = 18;

  // Header Bar (#76543B Coffee Brown)
  doc.setFillColor(118, 84, 59);
  doc.rect(0, 0, pageWidth, 24, 'F');

  doc.setTextColor(255, 252, 246);
  doc.setFontSize(16);
  doc.setFont('helvetica', 'bold');
  doc.text('Linkora — Incident Response Report', 14, 12);

  doc.setFontSize(9);
  doc.setFont('helvetica', 'normal');
  doc.setTextColor(245, 239, 228);
  doc.text('Stop. Scan. Stay Safe.', 14, 18);

  y = 32;

  // Metadata Box
  doc.setDrawColor(230, 216, 198);
  doc.setFillColor(255, 252, 246);
  doc.rect(14, y, pageWidth - 28, 30, 'FD');

  doc.setTextColor(56, 41, 31);
  doc.setFontSize(9);
  doc.setFont('helvetica', 'bold');
  doc.text('INCIDENT SUMMARY', 18, y + 7);

  doc.setFont('helvetica', 'normal');
  doc.text(`Reference: ${incident.id.slice(0, 12)}`, 18, y + 13);
  doc.text(`Category: ${playbookLabel}`, 18, y + 19);
  doc.text(`Occurred: ${new Date(incident.occurredAt).toLocaleString()}`, 18, y + 25);

  const assetLines = doc.splitTextToSize(`Affected System: ${incident.affectedAsset}`, 85);
  doc.text(assetLines, 108, y + 13);
  doc.text(`Severity: ${incident.severity.toUpperCase()}  |  Status: ${incident.status.toUpperCase()}`, 108, y + 25);

  y += 37;

  // Severity Banner
  let bannerColor: [number, number, number] = [118, 84, 59];
  if (incident.severity === 'critical') bannerColor = [153, 27, 27];
  else if (incident.severity === 'high') bannerColor = [146, 64, 14];
  else if (incident.severity === 'low') bannerColor = [22, 101, 52];

  doc.setFillColor(bannerColor[0], bannerColor[1], bannerColor[2]);
  doc.rect(14, y, pageWidth - 28, 11, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFontSize(10.5);
  doc.setFont('helvetica', 'bold');
  const cleanTitle = doc.splitTextToSize(incident.title, pageWidth - 36)[0] || incident.title;
  doc.text(cleanTitle, 18, y + 7.5);

  y += 18;

  const writeBlock = (heading: string, body: string) => {
    if (!body || y > 256) return;
    doc.setTextColor(56, 41, 31);
    doc.setFontSize(9.5);
    doc.setFont('helvetica', 'bold');
    doc.text(heading, 14, y);
    y += 5;

    doc.setFont('helvetica', 'normal');
    doc.setTextColor(111, 90, 75);
    const lines = doc.splitTextToSize(body, pageWidth - 28);
    doc.text(lines, 14, y);
    y += lines.length * 4.3 + 4;
  };

  writeBlock('Description', incident.description);
  writeBlock('Evidence & Observations', incident.evidenceNotes || 'No additional evidence notes recorded.');

  if (incident.evidenceFiles.length > 0) {
    const fileSummary = incident.evidenceFiles
      .map((f) => `${f.filename} (${Math.max(1, Math.round(f.sizeBytes / 1024))} KB)`)
      .join(', ');
    writeBlock('Attached Plain-Text Evidence Files', fileSummary);
  }

  writeBlock('Escalation Guidance', escalationGuidance);

  if (y < 248) {
    doc.setTextColor(56, 41, 31);
    doc.setFontSize(9.5);
    doc.setFont('helvetica', 'bold');
    doc.text('Response Workflow Progress', 14, y);
    y += 5;

    doc.setFontSize(8.5);
    doc.setFont('helvetica', 'normal');
    for (const step of workflowSteps) {
      if (y > 266) break;
      const done = incident.completedSteps.includes(step.stepNumber);
      doc.setTextColor(done ? 22 : 111, done ? 101 : 90, done ? 52 : 75);
      doc.text(`${done ? '[DONE]' : '[OPEN]'} ${step.stepNumber}. ${step.title}`, 14, y);
      y += 4.5;
    }
  }

  doc.setDrawColor(230, 216, 198);
  doc.line(14, 275, pageWidth - 14, 275);
  doc.setFontSize(7.5);
  doc.setTextColor(111, 90, 75);
  doc.setFont('helvetica', 'italic');
  doc.text(
    'Linkora documents your response steps and evidence notes locally/in your account. It does not automatically contain incidents or notify external authorities.',
    14,
    280,
    { maxWidth: pageWidth - 28 }
  );

  doc.save(`Linkora_Incident_${incident.id.slice(0, 8)}.pdf`);
}

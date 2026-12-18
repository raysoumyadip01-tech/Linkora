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
  doc.text('Linkora — Safety Report', 14, 12);

  doc.setFontSize(9);
  doc.setFont('helvetica', 'normal');
  doc.setTextColor(245, 239, 228);
  doc.text('Stop. Scan. Stay Safe.', 14, 18);

  y = 32;

  // Metadata Box
  doc.setDrawColor(230, 216, 198);
  doc.setFillColor(255, 252, 246);
  doc.rect(14, y, pageWidth - 28, 26, 'FD');

  doc.setTextColor(56, 41, 31);
  doc.setFontSize(9);
  doc.setFont('helvetica', 'bold');
  doc.text('CHECK SUMMARY', 18, y + 7);

  doc.setFont('helvetica', 'normal');
  doc.text(`Scan ID: ${scan.id.slice(0, 12)}`, 18, y + 13);
  doc.text(`Date: ${new Date(scan.timestamp).toUTCString()}`, 18, y + 19);

  const safeTargetText = doc.splitTextToSize(`Target: ${scan.sanitizedInput}`, 85);
  doc.text(safeTargetText, 108, y + 13);

  y += 34;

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
  doc.text(`ASSESSMENT: ${scan.verdict}`, 18, y + 8);

  y += 20;

  const renderSection = (title: string, content: string) => {
    doc.setTextColor(56, 41, 31);
    doc.setFontSize(9.5);
    doc.setFont('helvetica', 'bold');
    doc.text(title, 14, y);
    y += 5;

    doc.setFont('helvetica', 'normal');
    doc.setTextColor(111, 90, 75);
    const lines = doc.splitTextToSize(content, pageWidth - 28);
    doc.text(lines, 14, y);
    y += lines.length * 4.5 + 4;
  };

  renderSection('Overall Security Assessment', scan.explanation.overallAssessment);
  renderSection('Why This Result Was Produced', scan.explanation.whyProduced);
  renderSection('Recommended Next Action', scan.explanation.recommendedAction);
  renderSection('Verification Limitations', scan.explanation.verificationLimitations);

  // Main Findings
  doc.setTextColor(56, 41, 31);
  doc.setFontSize(10);
  doc.setFont('helvetica', 'bold');
  doc.text('Main Findings', 14, y);
  y += 5.5;

  doc.setFontSize(8.5);
  for (const check of scan.checks.slice(0, 7)) {
    if (y > 260) break;
    const statusLabel = `[${check.status.toUpperCase()}]`;
    doc.setFont('helvetica', 'bold');
    if (check.status === 'failed') doc.setTextColor(153, 27, 27);
    else if (check.status === 'warning') doc.setTextColor(146, 64, 14);
    else if (check.status === 'passed') doc.setTextColor(22, 101, 52);
    else doc.setTextColor(111, 90, 75);

    doc.text(statusLabel, 14, y);

    doc.setTextColor(56, 41, 31);
    doc.text(check.title, 34, y);

    doc.setFont('helvetica', 'normal');
    doc.setTextColor(111, 90, 75);
    const summaryLines = doc.splitTextToSize(check.summary, pageWidth - 42);
    doc.text(summaryLines, 34, y + 4);
    y += summaryLines.length * 4 + 4;
  }

  doc.setDrawColor(230, 216, 198);
  doc.line(14, 275, pageWidth - 14, 275);

  doc.setFontSize(7.5);
  doc.setTextColor(111, 90, 75);
  doc.setFont('helvetica', 'italic');
  doc.text(
    'Linkora reports are based on observable structure and available security checks at the time of inspection. No tool guarantees complete protection against every threat.',
    14,
    280,
    { maxWidth: pageWidth - 28 }
  );

  doc.save(`Linkora_${scan.scanType}_${scan.id.slice(0, 8)}.pdf`);
}

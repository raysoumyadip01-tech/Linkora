import React, { useState, useRef, useEffect } from 'react';
import jsQR from 'jsqr';
import { QrCode, Upload, Camera, VideoOff, Loader2, ArrowRight, AlertCircle, CheckCircle2, Copy, Check } from 'lucide-react';
import type { ScanResultPayload } from '../../../server/types/index.ts';
import { ScanProgressIndicator } from '../ScanProgressIndicator.tsx';

interface QrScannerProps {
  onScanComplete: (result: ScanResultPayload) => void;
}

const MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024; // 5MB

export const QrScanner: React.FC<QrScannerProps> = ({ onScanComplete }) => {
  const [tab, setTab] = useState<'upload' | 'camera'>('upload');
  const [decodedData, setDecodedData] = useState<string | null>(null);
  const [payloadType, setPayloadType] = useState<'url' | 'wifi' | 'contact' | 'text'>('text');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const [cameraActive, setCameraActive] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const animationFrameRef = useRef<number | null>(null);
  const streamRef = useRef<MediaStream | null>(null);

  useEffect(() => {
    return () => {
      stopCamera();
    };
  }, []);

  const stopCamera = () => {
    if (animationFrameRef.current) {
      cancelAnimationFrame(animationFrameRef.current);
      animationFrameRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    setCameraActive(false);
  };

  const startCamera = async () => {
    setCameraError(null);
    setError(null);
    setDecodedData(null);

    try {
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        throw new Error('Camera access is not supported by your browser.');
      }

      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      });

      streamRef.current = stream;
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play();
        setCameraActive(true);
        animationFrameRef.current = requestAnimationFrame(tickCamera);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Camera permission was denied.';
      setCameraError(msg);
      setCameraActive(false);
    }
  };

  const tickCamera = () => {
    if (!videoRef.current || videoRef.current.readyState !== videoRef.current.HAVE_ENOUGH_DATA) {
      animationFrameRef.current = requestAnimationFrame(tickCamera);
      return;
    }

    const video = videoRef.current;
    const canvas = document.createElement('canvas');
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });

    if (ctx) {
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(imageData.data, imageData.width, imageData.height, {
        inversionAttempts: 'dontInvert',
      });

      if (code && code.data) {
        handleQrDetected(code.data);
        stopCamera();
        return;
      }
    }

    animationFrameRef.current = requestAnimationFrame(tickCamera);
  };

  const handleQrDetected = (text: string) => {
    const trimmed = text.trim();
    setDecodedData(trimmed);

    if (/^https?:\/\//i.test(trimmed) || (trimmed.includes('.') && !trimmed.includes(' '))) {
      setPayloadType('url');
    } else if (trimmed.startsWith('WIFI:')) {
      setPayloadType('wifi');
    } else if (trimmed.includes('BEGIN:VCARD')) {
      setPayloadType('contact');
    } else {
      setPayloadType('text');
    }
  };

  const handleImageUpload = (file: File) => {
    setError(null);
    setDecodedData(null);

    if (!file.type.startsWith('image/')) {
      setError('Please upload a valid image file (PNG, JPG, or WEBP).');
      return;
    }

    if (file.size > MAX_QR_IMAGE_BYTES) {
      setError('Image file is too large. Please upload an image under 5MB.');
      return;
    }

    const reader = new FileReader();
    reader.onerror = () => {
      setError('We could not read that image file. Please try another screenshot.');
    };
    reader.onload = (e) => {
      const img = new Image();
      img.onerror = () => {
        setError('That image file appears corrupted or unsupported.');
      };
      img.onload = () => {
        const canvas = document.createElement('canvas');
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          setError('Could not initialize image decoder in this browser.');
          return;
        }

        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(imageData.data, imageData.width, imageData.height);

        if (code && code.data) {
          handleQrDetected(code.data);
        } else {
          setError('No readable QR code was found in this image. Please try a clearer, well-lit image.');
        }
      };
      img.src = e.target?.result as string;
    };
    reader.readAsDataURL(file);
  };

  const handleScanTarget = async () => {
    if (!decodedData) return;

    setLoading(true);
    setError(null);

    try {
      const resp = await fetch('/api/scan/qr-target', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decodedText: decodedData, payloadType }),
      });

      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || "We couldn't complete the security check right now. Please try again later.");
      }

      onScanComplete(data);
    } catch (err: unknown) {
      setError(
        err instanceof Error
          ? err.message
          : "We couldn't complete the security check right now. Please try again later."
      );
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return <ScanProgressIndicator scanType="qr" targetLabel={decodedData || 'QR Code Destination'} />;
  }

  return (
    <div className="w-full max-w-2xl mx-auto space-y-6">
      <div className="text-center space-y-2">
        <h2 className="text-xl sm:text-2xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
          QR Code Scanner
        </h2>
        <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596] max-w-md mx-auto">
          Decode and inspect QR destinations safely before visiting.
        </p>
      </div>

      {/* Mode Selector */}
      <div className="flex rounded-[2px] p-1 bg-[#F5EFE4] dark:bg-[#1C1511] max-w-xs mx-auto border border-[#E6D8C6] dark:border-[#3D3027]">
        <button
          type="button"
          onClick={() => {
            stopCamera();
            setTab('upload');
          }}
          className={`flex-1 py-2 text-xs font-semibold rounded-[2px] flex items-center justify-center gap-1.5 transition-colors cursor-pointer ${
            tab === 'upload'
              ? 'bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] border border-[#E6D8C6] dark:border-[#3D3027]'
              : 'text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F]'
          }`}
        >
          <Upload className="w-3.5 h-3.5" />
          <span>Upload Image</span>
        </button>
        <button
          type="button"
          onClick={() => setTab('camera')}
          className={`flex-1 py-2 text-xs font-semibold rounded-[2px] flex items-center justify-center gap-1.5 transition-colors cursor-pointer ${
            tab === 'camera'
              ? 'bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] border border-[#E6D8C6] dark:border-[#3D3027]'
              : 'text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F]'
          }`}
        >
          <Camera className="w-3.5 h-3.5" />
          <span>Use Camera</span>
        </button>
      </div>

      {tab === 'upload' && (
        <label
          htmlFor="qr-file-input"
          className="flex flex-col items-center justify-center p-8 rounded-[2px] border border-dashed border-[#C69A6D] dark:border-[#76543B] bg-[#F5EFE4]/40 dark:bg-[#1C1511]/40 hover:bg-[#F5EFE4]/80 dark:hover:bg-[#1C1511] cursor-pointer transition-colors"
        >
          <QrCode className="w-11 h-11 text-[#76543B] dark:text-[#C69A6D] mb-3 stroke-[1.5]" />
          <span className="text-sm font-semibold text-[#38291F] dark:text-[#F5EFE4]">
            Click to choose a QR code image
          </span>
          <span className="text-xs text-[#6F5A4B] dark:text-[#B8A596] mt-1">
            PNG, JPG, or WEBP up to 5MB (decoded privately in your browser)
          </span>
          <input
            id="qr-file-input"
            type="file"
            accept="image/*"
            className="hidden"
            onChange={(e) => {
              if (e.target.files?.[0]) {
                handleImageUpload(e.target.files[0]);
              }
            }}
          />
        </label>
      )}

      {tab === 'camera' && (
        <div className="space-y-4">
          <div className="relative aspect-video max-w-md mx-auto rounded-[2px] overflow-hidden border border-[#E6D8C6] dark:border-[#3D3027] bg-[#1C1511] flex items-center justify-center">
            <video
              ref={videoRef}
              className={`w-full h-full object-cover ${cameraActive ? 'block' : 'hidden'}`}
              playsInline
              muted
            />

            {!cameraActive && (
              <div className="text-center p-6 space-y-3">
                <VideoOff className="w-10 h-10 text-[#B8A596] mx-auto" />
                <div className="text-xs text-[#F5EFE4]">Camera preview is off.</div>
                <button
                  type="button"
                  onClick={startCamera}
                  className="px-4 py-2 rounded-[2px] bg-[#76543B] text-[#FFFCF6] text-xs font-semibold hover:bg-[#5D422E] transition-colors cursor-pointer"
                >
                  Start Camera
                </button>
              </div>
            )}

            {cameraActive && (
              <div className="absolute inset-0 pointer-events-none flex items-center justify-center">
                <div className="w-44 h-44 border-2 border-[#C69A6D]" />
              </div>
            )}
          </div>

          {cameraActive && (
            <div className="text-center">
              <button
                type="button"
                onClick={stopCamera}
                className="text-xs font-semibold text-[#6F5A4B] hover:text-[#991B1B] cursor-pointer"
              >
                Stop Camera
              </button>
            </div>
          )}

          {cameraError && (
            <div className="p-3.5 rounded-[2px] bg-[#FEF2F2] dark:bg-[#451A1A] border border-[#DC2626] dark:border-[#991B1B] text-[#991B1B] dark:text-[#FCA5A5] text-xs flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{cameraError}</span>
            </div>
          )}
        </div>
      )}

      {/* Decoded Destination Preview (Never auto-opened) */}
      {decodedData && (
        <div className="p-5 rounded-[2px] border border-[#C69A6D] dark:border-[#76543B] bg-[#F5EFE4]/60 dark:bg-[#1C1511] space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[#166534] dark:text-[#86EFAC]">
              <CheckCircle2 className="w-4 h-4" />
              <span>Destination Preview ({payloadType.toUpperCase()})</span>
            </div>
            <span className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">Not opened automatically</span>
          </div>

          <div className="p-3.5 rounded-[2px] bg-[#FFFCF6] dark:bg-[#261D17] border border-[#E6D8C6] dark:border-[#3D3027] text-xs font-mono break-all text-[#38291F] dark:text-[#F5EFE4] max-h-36 overflow-y-auto">
            {decodedData}
          </div>

          <div className="flex flex-col sm:flex-row gap-2.5">
            <button
              type="button"
              onClick={handleScanTarget}
              disabled={loading}
              className="flex-1 py-3 px-4 rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] font-semibold text-xs hover:bg-[#5D422E] dark:hover:bg-[#D9B48F] transition-colors flex items-center justify-center gap-2 cursor-pointer"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Checking safety...</span>
                </>
              ) : (
                <>
                  <span>Check Destination Safety</span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => {
                navigator.clipboard.writeText(decodedData);
                setCopied(true);
                setTimeout(() => setCopied(false), 2000);
              }}
              className="px-4 py-3 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] flex items-center justify-center gap-1.5 cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-[#166534]" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy Text'}</span>
            </button>
          </div>
        </div>
      )}

      {error && (
        <div className="p-3.5 rounded-[2px] bg-[#FEF2F2] dark:bg-[#451A1A] border border-[#DC2626] dark:border-[#991B1B] text-[#991B1B] dark:text-[#FCA5A5] text-xs flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
    </div>
  );
};

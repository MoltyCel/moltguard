export interface PredictionTrackCredentialSubject {
  id: string;
  wallet: string;
  platform: "polymarket";
  predictionScore: number;
  scoreBreakdown: {
    roi: number;
    volume: number;
    sampleSize: number;
    recency: number;
  };
  trackRecord: {
    totalBets: number;
    totalVolume: number;
    netPnl: number;
  };
  period: {
    /** First trade of the wallet. Missing when Polymarket did not name it. */
    from?: string;
    /** Last sync of the record. */
    to: string;
  };
  anchorTx?: string;
}

export const PredictionTrackCredentialType = ["VerifiableCredential", "PredictionTrackCredential"] as const;

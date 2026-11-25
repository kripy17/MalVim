import React from 'react';
import { ExportReportModal, ExportReportModalProps } from '../../components/modals/ExportReportModal';

export const ExportCaseModal: React.FC<ExportReportModalProps> = (props) => {
  return <ExportReportModal {...props} />;
};

export default ExportCaseModal;

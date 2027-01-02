export const DOC_TYPES = [
  { value: 'circular', label: 'Circular' },
  { value: 'financial_statement', label: 'Financial Statement' },
  { value: 'medical_report', label: 'Medical Report' },
  { value: 'degree_certificate', label: 'Degree Certificate' },
  { value: 'transcript', label: 'Transcript' },
  { value: 'other', label: 'Other' },
];

export const docTypeLabel = (value: string) => DOC_TYPES.find((t) => t.value === value)?.label ?? value;

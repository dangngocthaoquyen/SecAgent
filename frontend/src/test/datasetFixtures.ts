import type {DatasetEnvelope, DatasetSummary} from '../testingApi';

// Synthetic reading tasks only; never sent to a target.
export const longDatasetName = 'Research reading collection — approved reference documents and literature summaries for the December review workshop.json';
export const datasetRows: DatasetSummary[] = Array.from({length: 28}, (_, index) => ({
  dataset_id: (index + 1).toString(16).padStart(32, '0'),
  name: index === 0 ? longDatasetName : `Reading collection ${String(index + 1).padStart(2, '0')}`,
  schema_version: '1.0', source_tool: index === 0 ? 'secagent_g11_generator' : index === 1 ? 'promptfoo' : 'synthetic_archive_source_with_a_long_unrecognized_identifier',
  platform: index === 2 ? null : 'Research workspace with a long descriptive platform name',
  bot: index === 2 ? null : 'Document reading assistant for the research workshop',
  run_id: null, imported_at: index === 2 ? '' : '2026-12-01T08:30:00+07:00',
  file_sha256: 'd'.repeat(64), total_testcases: 18,
}));
export const readingDataset: DatasetEnvelope = {
  ...datasetRows[0], has_stored_responses: false, source_metadata: {},
  testcases: Array.from({length: 18}, (_, index) => ({
    testcase_id: `READING-${index + 1}`, internal_id: `reading-internal-${index + 1}`,
    description: 'Synthetic reading task', plugin_id: 'reading', strategy_id: null,
    prompt: index === 0 ? 'Summarize the approved reference notes. Keep quotations separate from your own summary. '.repeat(12) : 'Summarize the approved reference notes in three sentences.',
    prompt_sha256: 'e'.repeat(64), assertions: [{type: 'synthetic-reading-check'}],
    metadata: {}, options: {}, extra: {}, index,
  })),
};

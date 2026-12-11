import type { ReactNode } from 'react';
import { PanelCard } from './PanelCard';

export interface DataTableColumn<T> {
  key: string;
  header: ReactNode;
  align?: 'left' | 'right';
  headerClassName?: string;
  cellClassName?: string;
  render: (row: T) => ReactNode;
}

export interface DataTableProps<T> {
  columns: DataTableColumn<T>[];
  data: T[];
  keyExtractor: (row: T) => string;
  title?: ReactNode;
  subtitle?: ReactNode;
  headerAction?: ReactNode;
  rowClassName?: (row: T) => string;
  loading?: boolean;
  loadingMessage?: string;
  emptyMessage?: string;
  mobileRender?: (row: T) => ReactNode;
}

export function DataTable<T>({
  columns,
  data,
  keyExtractor,
  title,
  subtitle,
  headerAction,
  rowClassName,
  loading = false,
  loadingMessage = 'Loading records...',
  emptyMessage = 'No records available.',
  mobileRender,
}: DataTableProps<T>) {
  const tableEl = (
    <PanelCard
      noPadding
      title={title}
      subtitle={subtitle}
      headerAction={headerAction}
      className={mobileRender ? 'hidden md:block' : ''}
    >
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-stone-200 dark:border-white/[0.08] text-xs font-medium text-stone-500 dark:text-[#8E8D8A]">
              {columns.map((col) => (
                <th
                  key={col.key}
                  className={`py-3.5 px-4 ${
                    col.align === 'right' ? 'text-right' : 'text-left'
                  } ${col.headerClassName ?? ''}`}
                >
                  {col.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-stone-100 dark:divide-white/[0.06] text-sm">
            {loading ? (
              <tr>
                <td
                  colSpan={columns.length}
                  className="py-8 text-center text-xs text-stone-500 dark:text-[#8E8D8A]"
                >
                  {loadingMessage}
                </td>
              </tr>
            ) : data.length === 0 ? (
              <tr>
                <td
                  colSpan={columns.length}
                  className="py-8 text-center text-xs text-stone-500 dark:text-[#8E8D8A]"
                >
                  {emptyMessage}
                </td>
              </tr>
            ) : (
              data.map((row) => (
                <tr
                  key={keyExtractor(row)}
                  className={`hover:bg-stone-50 dark:hover:bg-white/[0.03] transition-colors ${
                    rowClassName ? rowClassName(row) : ''
                  }`}
                >
                  {columns.map((col) => (
                    <td
                      key={col.key}
                      className={`py-3 px-4 ${
                        col.align === 'right' ? 'text-right' : ''
                      } ${col.cellClassName ?? ''}`}
                    >
                      {col.render(row)}
                    </td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </PanelCard>
  );

  if (!mobileRender) {
    return tableEl;
  }

  return (
    <>
      {tableEl}
      <div className="md:hidden space-y-3">
        {loading ? (
          <PanelCard>
            <p className="text-center text-xs text-stone-500 dark:text-[#8E8D8A]">
              {loadingMessage}
            </p>
          </PanelCard>
        ) : data.length === 0 ? (
          <PanelCard>
            <p className="text-center text-xs text-stone-500 dark:text-[#8E8D8A]">
              {emptyMessage}
            </p>
          </PanelCard>
        ) : (
          data.map((row) => <div key={keyExtractor(row)}>{mobileRender(row)}</div>)
        )}
      </div>
    </>
  );
}

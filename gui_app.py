# =========================================================
# ФАЙЛ: gui_app.py (Окончательная версия с Логированием)
# =========================================================

import tkinter as tk
from tkinter import filedialog, ttk, messagebox, Toplevel, scrolledtext
import threading
import sys
import os
import logging
from datetime import datetime
from collections import defaultdict

# --- Класс для перенаправления вывода в ScrolledText ---
class TextHandler(logging.Handler):
    def __init__(self, text_widget):
        super().__init__()
        self.text_widget = text_widget
        self.formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt='%H:%M:%S')

    def emit(self, record):
        msg = self.formatter.format(record) + '\n'
        self.text_widget.insert(tk.END, msg)
        # Автоматический скролл
        self.text_widget.see(tk.END)
        self.text_widget.update_idletasks() # Принудительное обновление

# --- Убедитесь, что файл логики доступен ---
try:
    # Важно: нам нужна функция parse_file_lines из логики для подсчета total
    from crypto_key_analyzer_gui_ready import process_file_privkeys, process_single_privkey, parse_line_allow_label, MAX_WORKERS 
except ImportError:
    print("Ошибка: Не удалось найти файл 'crypto_key_analyzer_gui_ready.py'.")
    sys.exit(1)


class KeyAnalyzerApp:
    def __init__(self, master):
        self.master = master
        master.title("Crypto Key Analyzer")
        master.geometry("1100x800") 

        # --- Переменные ---
        self.file_path = tk.StringVar()
        self.single_key_input = tk.StringVar()
        self.results = {} 
        self.processed_count = 0
        self.total_keys = 0 # Новая переменная для общего количества ключей

        # --- Настройка стилей ---
        style = ttk.Style()
        style.configure("TFrame", padding=10)
        style.configure("TButton", padding=5)

        # --- Главные фреймы ---
        self.control_frame = ttk.Frame(master)
        self.control_frame.pack(padx=10, pady=10, fill='x')

        self.table_frame = ttk.Frame(master)
        self.table_frame.pack(padx=10, pady=10, fill='both', expand=True)
        
        self.action_frame = ttk.Frame(master)
        self.action_frame.pack(padx=10, pady=(0, 10), fill='x')

        # --- Виджеты для ввода и запуска (control_frame) ---
        ttk.Label(self.control_frame, text="1. Введите один приватный ключ (HEX):").grid(row=0, column=0, sticky='w', pady=2)
        ttk.Entry(self.control_frame, textvariable=self.single_key_input, width=70).grid(row=1, column=0, padx=5, pady=2, sticky='ew')
        ttk.Button(self.control_frame, text="Анализировать ключ", command=self.start_analysis_single).grid(row=1, column=1, padx=5, pady=2)
        
        ttk.Label(self.control_frame, text="2. Выбрать файл с ключами (.txt):").grid(row=2, column=0, sticky='w', pady=5)
        ttk.Entry(self.control_frame, textvariable=self.file_path, width=70, state='readonly').grid(row=3, column=0, padx=5, pady=2, sticky='ew')
        ttk.Button(self.control_frame, text="Выбрать файл", command=self.select_file).grid(row=3, column=1, padx=5, pady=2)
        ttk.Button(self.control_frame, text="Анализировать файл", command=self.start_analysis_file).grid(row=3, column=2, padx=5, pady=2)

        # --- Виджеты для действий (action_frame) ---
        ttk.Button(self.action_frame, text="💾 Сохранить Результаты (CSV)", command=self.save_results_to_csv).pack(side='left', padx=10)
        ttk.Button(self.action_frame, text="📊 Подробная Статистика", command=self.show_statistics).pack(side='left', padx=10)


        # --- Виджеты для отображения результатов (table_frame) ---
        self.tree = self.create_result_table(self.table_frame)
        self.tree.pack(fill='both', expand=True)

        # --- Поле для Логирования ---
        ttk.Label(master, text="Логирование и Ошибки:").pack(padx=10, pady=(10, 0), fill='x')
        self.log_area = scrolledtext.ScrolledText(master, height=8, state='normal', font=("Consolas", 9))
        self.log_area.pack(padx=10, pady=(0, 5), fill='x')
        
        # --- Статус бар ---
        self.status_bar = ttk.Label(master, text="Готов", relief=tk.SUNKEN, anchor='w')
        self.status_bar.pack(side=tk.BOTTOM, fill='x')
        
        # --- Настройка логирования для перенаправления в GUI ---
        self.setup_logging()

    def setup_logging(self):
        """Настраивает Python-логирование для вывода в ScrolledText."""
        # Очищаем существующие хэндлеры, чтобы избежать дублирования
        root_logger = logging.getLogger()
        for h in root_logger.handlers[:]:
            if isinstance(h, logging.StreamHandler):
                root_logger.removeHandler(h)

        # Создаем наш кастомный хэндлер
        self.log_handler = TextHandler(self.log_area)
        self.log_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt='%H:%M:%S'))
        
        # Добавляем его к корневому логгеру
        root_logger.addHandler(self.log_handler)
        root_logger.setLevel(logging.INFO)
        logging.info("Логирование перенаправлено в GUI.")


    def create_result_table(self, parent):
        """Создает Treeview для отображения результатов."""
        columns = ("label", "network", "address", "balance", "priv_preview")
        tree = ttk.Treeview(parent, columns=columns, show='headings')
        
        tree.heading("label", text="Метка")
        tree.heading("network", text="Сеть")
        tree.heading("address", text="Адрес")
        tree.heading("balance", text="Баланс")
        tree.heading("priv_preview", text="Ключ (Предосмотр)")

        tree.column("label", width=100, anchor='w')
        tree.column("network", width=80, anchor='center')
        tree.column("address", width=250, anchor='w')
        tree.column("balance", width=150, anchor='e')
        tree.column("priv_preview", width=150, anchor='w')
        
        vsb = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side='right', fill='y')

        tree.tag_configure('highlight', background='light green')
        tree.tag_configure('error', background='#FFCCCC')

        return tree

    def select_file(self):
        """Открывает диалог выбора файла и сохраняет путь."""
        f_path = filedialog.askopenfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        if f_path:
            self.file_path.set(f_path)
            logging.info(f"Выбран файл: {os.path.basename(f_path)}")
            # Пытаемся сразу посчитать общее количество ключей для отображения
            self.total_keys = self.count_valid_keys(f_path)
            self.status_bar.config(text=f"Файл готов. Обнаружено ключей: {self.total_keys}")

    def count_valid_keys(self, path):
        """Подсчитывает количество валидных ключей в файле."""
        count = 0
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                for ln in f:
                    ln = ln.strip()
                    if ln:
                        _, key = parse_line_allow_label(ln)
                        if key:
                            count += 1
        except Exception as e:
            logging.error(f"Ошибка при подсчете ключей: {e}")
            return 0
        return count


    def start_analysis_file(self):
        """Запускает обработку файла в отдельном потоке с Real-time обновлением."""
        path = self.file_path.get()
        if not path or not os.path.exists(path):
            messagebox.showerror("Ошибка", "Пожалуйста, выберите действительный файл.")
            return
            
        self.total_keys = self.count_valid_keys(path)
        if self.total_keys == 0:
            messagebox.showwarning("Предупреждение", "В файле не найдено валидных приватных ключей.")
            return

        self.clear_table()
        self.results = {}
        self.processed_count = 0
        
        self.status_bar.config(text=f"Анализ файла... Запущено потоков: {MAX_WORKERS}. Всего ключей: {self.total_keys}")
        logging.info(f"Начат анализ файла '{os.path.basename(path)}'. Общее количество ключей для обработки: {self.total_keys}")
        
        # Запуск функции обработки в отдельном потоке
        thread = threading.Thread(target=self.run_file_analysis, args=(path, self.update_realtime_progress))
        thread.start()

    def start_analysis_single(self):
        """Запускает анализ одного ключа в отдельном потоке."""
        key = self.single_key_input.get().strip()
        if not key:
            messagebox.showerror("Ошибка", "Пожалуйста, введите приватный ключ.")
            return
        
        self.clear_table()
        self.results = {}
        self.processed_count = 0
        self.total_keys = 1 # Устанавливаем общее количество
        self.status_bar.config(text="Анализ одного ключа...")
        logging.info(f"Начат анализ одиночного ключа: {key[:16]}...")

        thread = threading.Thread(target=self.run_single_key_analysis, args=(key,))
        thread.start()
        
    def run_file_analysis(self, path, callback):
        """Выполняет обработку файла и обновляет GUI (с callback)."""
        try:
            # results будет содержать финальный словарь, но callback будет обновлять GUI
            results = process_file_privkeys(path, callback=callback, max_workers=MAX_WORKERS)
            self.results = results
            
            # Финальное сообщение после завершения всех потоков
            self.master.after(0, self.status_bar.config, {'text': f"Анализ завершен. Всего обработано {len(self.results)} записей."})
            logging.info("Анализ файла успешно завершен.")
        except Exception as e:
            self.master.after(0, self.status_bar.config, {'text': f"Ошибка анализа файла: {e}"})
            self.master.after(0, messagebox.showerror, "Ошибка", f"Произошла ошибка: {e}")
            logging.exception(f"Критическая ошибка в run_file_analysis: {e}")


    def run_single_key_analysis(self, key):
        """Выполняет обработку одного ключа и обновляет GUI."""
        try:
            rows = process_single_privkey("", key)
            
            results = {f"single_{i}": row for i, row in enumerate(rows)}
            self.results = results

            self.master.after(0, self.update_table, results)
            self.master.after(0, self.status_bar.config, {'text': "Анализ ключа завершен."})
            logging.info("Анализ одиночного ключа завершен.")
        except Exception as e:
            self.master.after(0, self.status_bar.config, {'text': f"Ошибка анализа ключа: {e}"})
            self.master.after(0, messagebox.showerror, "Ошибка", f"Произошла ошибка: {e}")
            logging.exception(f"Критическая ошибка в run_single_key_analysis: {e}")

    # --- ФУНКЦИЯ ДЛЯ ОБНОВЛЕНИЯ В РЕАЛЬНОМ ВРЕМЕНИ (Callback) ---
    def update_realtime_progress(self, processed, total, new_row_data):
        """
        Обновляет GUI, получая данные из фонового потока.
        """
        def update_gui():
            # 1. Обновление счетчиков
            self.processed_count = processed
            self.total_keys = total
            
            # 2. Обновление таблицы: Вставляем новую строку
            tags = []
            if new_row_data.get("balance", 0) > 0:
                tags.append('highlight')
            if new_row_data.get("network", "") in ("Invalid", "ERR"):
                tags.append('error')
            
            self.tree.insert("", tk.END, values=(
                new_row_data.get("label", ""),
                new_row_data.get("network", ""),
                new_row_data.get("address", ""),
                f"{new_row_data.get('balance', 0.0):.8f}",
                new_row_data.get("priv_preview", "")
            ), tags=tuple(tags))
            
            # Автоматический скролл к последней записи
            self.tree.yview_moveto(1)
            
            # 3. Обновление статус-бара
            progress_percent = processed/total*100 if total > 0 else 0
            self.status_bar.config(text=f"Прогресс: {processed}/{total} ({progress_percent:.1f}%) | Последняя сеть: {new_row_data.get('network')}")
            
            # 4. Сохранение результата в общее хранилище
            uniq = f"{new_row_data.get('priv_hex')}_{new_row_data.get('network')}_{processed}"
            self.results[uniq] = new_row_data

        # Передаем задачу обновления в главный поток Tkinter
        self.master.after(0, update_gui)
    # -------------------------------------------------------------------

    def clear_table(self):
        """Очищает Treeview."""
        for item in self.tree.get_children():
            self.tree.delete(item)

    def update_table(self, results):
        """Заполняет Treeview данными из результатов (используется для одиночного ключа)."""
        self.clear_table()
        for key, row in results.items():
            tags = []
            if row.get("balance", 0) > 0:
                tags.append('highlight')
            if row.get("network", "") in ("Invalid", "ERR"):
                tags.append('error')
                 
            self.tree.insert("", tk.END, values=(
                row.get("label", ""),
                row.get("network", ""),
                row.get("address", ""),
                f"{row.get('balance', 0.0):.8f}",
                row.get("priv_preview", "")
            ), tags=tuple(tags))

    def save_results_to_csv(self):
        """Открывает диалог сохранения файла и сохраняет текущие результаты в CSV."""
        if not self.results:
            messagebox.showwarning("Предупреждение", "Нет результатов для сохранения.")
            return

        default_filename = f"derived_balances_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        
        filepath = filedialog.asksaveasfilename(
            defaultextension=".csv",
            initialfile=default_filename,
            filetypes=[("CSV files", "*.csv")]
        )
        
        if filepath:
            try:
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write("label,network,address,balance,priv_preview,priv_hex\n")
                    for _, d in self.results.items():
                        label_clean = str(d.get('label','')).replace(',', ';')
                        f.write(f"{label_clean},{d.get('network','')},{d.get('address','')},{d.get('balance',0)},{d.get('priv_preview','')},{d.get('priv_hex','')}\n")
                messagebox.showinfo("Успех", f"Результаты сохранены в:\n{filepath}")
                logging.info(f"Результаты сохранены в CSV: {os.path.basename(filepath)}")
            except Exception as e:
                messagebox.showerror("Ошибка сохранения", f"Не удалось сохранить файл: {e}")
                logging.error(f"Не удалось сохранить CSV: {e}")

    def show_statistics(self):
        """Открывает новое окно с краткой статистикой."""
        if not self.results:
            messagebox.showwarning("Предупреждение", "Нет результатов для анализа статистики.")
            return

        stats = defaultdict(lambda: {'count': 0, 'balance_sum': 0.0, 'positive_balance': 0})
        total_rows = len(self.results)
        
        # Сбор статистики
        for _, row in self.results.items():
            net = row.get("network", "Unknown")
            bal = row.get("balance", 0.0)

            stats[net]['count'] += 1
            stats[net]['balance_sum'] += bal
            if bal > 0:
                stats[net]['positive_balance'] += 1
        
        # Формирование текста статистики
        stat_text = f"--- Общая Статистика Анализа ---\n"
        stat_text += f"Дата и время: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        stat_text += f"Всего обработанных записей (строк): {total_rows}\n"
        stat_text += f"Общее количество уникальных ключей в файле: {self.total_keys}\n\n"
        
        stat_text += f"--- Статистика по Сетям ---\n"
        
        # Вывод в виде таблицы
        header = f"{'Сеть':<15}{'Записей':>10}{'С положит. балансом':>25}{'Общий Баланс':>20}\n"
        separator = "-" * (15 + 10 + 25 + 20) + "\n"
        stat_text += header + separator
        
        for net, data in sorted(stats.items()):
            stat_text += f"{net:<15}{data['count']:>10}{data['positive_balance']:>25}{data['balance_sum']:>20.8f}\n"

        # Создание нового окна
        stats_window = Toplevel(self.master)
        stats_window.title("Подробная Статистика")
        stats_window.geometry("700x400")
        
        ttk.Label(stats_window, text="Сводка Результатов Анализа", font=("Arial", 14, "bold")).pack(pady=10)
        
        text_area = scrolledtext.ScrolledText(stats_window, wrap=tk.WORD, width=80, height=20, font=("Courier", 10))
        text_area.insert(tk.INSERT, stat_text)
        text_area.config(state=tk.DISABLED) # Запрет редактирования
        text_area.pack(padx=10, pady=10, fill='both', expand=True)


if __name__ == "__main__":
    root = tk.Tk()
    app = KeyAnalyzerApp(root)
    root.mainloop()
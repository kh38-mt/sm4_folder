import sys
import getpass
import os
from filevault import FileVault 
import cProfile
import pstats

def main():
    # 初始化文件库对象，使用当前目录
    vault = FileVault(".")
    is_logged_in = False

    # 自动创建需要的文件夹
    for folder in ['srcfolder', 'desfolder']:
        if not os.path.exists(folder):
            os.makedirs(folder)

    while True:
        print("\n=== 国密安全文件库 (十六进制测试版) ===")
        print("1. 注册 (首次导入文件夹)")
        print("2. 登录 (解锁文件库)")
        print("3. 查看文件列表")
        print("4. 导入单个文件")
        print("5. 导出单个文件")
        print("0. 退出")
        
        choice = input("请选择操作 [0-5]: ").strip()

        if choice == '1':
            print("\n--- 用户注册 ---")
            hex_input = getpass.getpass("请设置主密码 (请输入 32 位十六进制字符串): ").strip()
            if not hex_input:
                print("错误：密码不能为空")
                continue
            try:
                password_bytes = bytes.fromhex(hex_input)
            except ValueError:
                print("错误：输入的密码不是合法的十六进制格式！")
                continue

            confirm_hex = getpass.getpass("请再次输入确认: ").strip()
            if hex_input != confirm_hex:
                print("错误：两次输入的密码不一致")
                continue
            vault.register(password_bytes)
            print("注册成功，明文已清理。请重新选择登录。")

        elif choice == '2':
            print("\n--- 文件库登录 ---")
            hex_input = getpass.getpass("请输入主密码 (32 位十六进制字符串): ").strip()
            
            try:
            
                password_bytes = bytes.fromhex(hex_input)
            except ValueError:
                print("错误：输入的密码不是合法的十六进制格式！")
                continue
                
            if vault.login(password_bytes):
                is_logged_in = True
            else:
                is_logged_in = False

        elif choice == '3':
            print("\n--- 文件列表 ---")
            if not is_logged_in:
                print("错误：请先登录解锁文件库")
                continue
            files = vault.list_files()
            if not files:
                print("库内当前没有文件")
            else:
                for idx, name in enumerate(files, 1):
                    time = vault.metadata["files"][name]["import_time"]
                    print(f"[{idx}] {name} (时间: {time})")

        elif choice == '4':
            print("\n--- 导入文件 ---")
            if not is_logged_in:
                print("错误：请先登录")
                continue
            filename = input("请输入 srcfolder 中的文件名: ").strip()
            src_path = os.path.join('srcfolder', filename)
            if not os.path.exists(src_path):
                print("错误：找不到该文件")
                continue
            vault.add_file(src_path, filename)

        elif choice == '5':
            print("\n--- 导出文件 ---")
            if not is_logged_in:
                print("错误：请先登录")
                continue
            filename = input("请输入要导出的原文件名: ").strip()
            vault.remove_file(filename)

        elif choice == '0':
            vault.master_key = None
            vault.metadata = {}
            if os.path.exists('json.db'):
                os.remove('json.db')
            print("安全退出。")
            sys.exit(0)

        else:
            print("错误：无效的选项")

if __name__ == "__main__":
    try:
        profiler = cProfile.Profile()
        profiler.enable()
        main()
    except KeyboardInterrupt:
        print("\n程序强行终止...")
        sys.exit(0)
    finally:
        profiler.disable()  # 停止追踪
        print("\n" + "="*25 + " cProfile CPU 耗时报告 (tottime 排序) " + "="*25)
        stats = pstats.Stats(profiler, stream=sys.stdout)
        # 按照你在命令行中指定的 'tottime'（纯函数运行时间）进行降序排序
        # print_stats(20) 代表只打印耗时最高的前 20 个函数，避免刷屏
        stats.sort_stats('tottime').print_stats(20)
        print("="*80 + "\n")
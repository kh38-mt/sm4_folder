import os
import json
from datetime import datetime
from endecrypt import process_file_parallel
#from endecrypt import process_file#(input_path, output_path, key, mode='encrypt')
from sm4 import sm4_crypt_block,sm4_key_schedule
class FileVault:
    def __init__(self, vault_path):
        self.vault_path = vault_path  # 文件库的根目录
        self.metadata = {}            # 存放文件映射、IV、被加密的DEK等
        self.master_key = None        # 成功登录后驻留内存的主密钥
        
    def initialize_vault_metadata(self, password):
        # 1. 强密码学随机数生成 16 字节的 Salt (128-bit)
        salt = os.urandom(16)
        # 转换为 16 进制字符串，方便写入 JSON
        salt_hex = salt.hex()
        with open("vault.salt", "wb") as f_salt:
            f_salt.write(salt)
        self.master_key = salt+password
        # 2. 构造符合设计规范的字典结构
        metadata = {
            "magic": "VAULT_MAGIC_OK",
            "vault_version": "1.0",
            "created_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "kdf_salt": salt_hex,        # 写入本地配置的盐
            "file_count": 0,             # 初始文件数为 0
            "files": {}                  # 初始文件映射表为空
        }
        self.metadata=metadata
    def register(self, password):
        self.initialize_vault_metadata(password)
        #batch_encrypt_folder(src_folder='srcfolder', dest_folder='desfolder',key=self.master_key,mode='encrypt')
        for file_name in os.listdir('srcfolder'):
            input_path = os.path.join('srcfolder', file_name)
            # 只处理文件，跳过子文件夹
            self.add_file('srcfolder',file_name)
        json_str = json.dumps(self.metadata, ensure_ascii=False)
        json_bytes = json_str.encode('utf-8')
        with open('json.db', "wb") as f_out:       
            f_out.write(json_bytes)    # 紧接着写入整体 JSON 密文主体
        process_file_parallel('json.db','encrypt_json.db',key=self.master_key, mode='encrypt')
        self.cleanup(src_folder="srcfolder")
    def login(self, password):
        with open('vault.salt','rb')as f_salt:
            salt_bytes = f_salt.read(16)
        trykey=salt_bytes+password
        process_file_parallel('encrypt_json.db','json.db',trykey, mode='decrypt')
        with open('json.db', "rb") as f_in:
            json_bytes = f_in.read()
        json_str = json_bytes.decode('utf-8')
        metadata_dict = json.loads(json_str)
        if metadata_dict.get("magic") == "VAULT_MAGIC_OK":
            print("密码验证通过，数据解析成功！")
            self.master_key = salt_bytes+password
            with open('metadata.json', "w", encoding="utf-8") as f_out:
            # indent=4 可以让生成的 json 自动换行缩进，用记事本打开非常漂亮
                json.dump(metadata_dict, f_out, indent=4, ensure_ascii=False)
            print(f"转换成功！普通的明文 JSON 文件已保存至: {'metadata.json'}")
            os.remove('json.db')
            self.master_key = trykey
            self.metadata = metadata_dict
            return 1
        else:
            print("警告Magic Number 不匹配，可能密码错误或文件已损坏，但仍尝试导出。")
        
    def add_file(self, src_file_path,file_name):
        if(self.master_key!=None):
            if self.master_key is not None:
        # 1. 随机生成针对该文件的独立密钥 (DEK)
                file_dek = os.urandom(16)
            process_file_parallel(os.path.join('srcfolder', file_name),os.path.join('desfolder',f'{file_name}.sm4'),file_dek,mode='encrypt')
            os.remove(os.path.join('srcfolder', file_name))
            round_keys = sm4_key_schedule(self.master_key)
            encrypted_dek = sm4_crypt_block(round_keys, file_dek)
            self.metadata["files"][file_name] = {
            "import_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "encrypt_name": file_name + ".sm4",
            "encrypted_key": encrypted_dek.hex() , # 👈 跟着文件信息一起走
            "exist" :1
        }
    def remove_file(self,file_name):
        if(self.master_key!=None):
            round_keys = sm4_key_schedule(self.master_key)[::-1]
            hex_key_str = self.metadata["files"][file_name]['encrypted_key']
            encrypted_dek_bytes = bytes.fromhex(hex_key_str)
            file_dek= sm4_crypt_block(round_keys,encrypted_dek_bytes)
            process_file_parallel(os.path.join('desfolder',f'{file_name}.sm4'),os.path.join('srcfolder',f'{file_name}'),file_dek,mode='decrypt')
            os.remove(os.path.join('desfolder',f'{file_name}.sm4'))
            self.metadata["files"][file_name]['remove']=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.metadata["files"][file_name]['exist']=0
            self.metadata["file_count"] -= 1
    def list_files(self):
        return list(self.metadata['files'].keys())
    def cleanup(self, src_folder="srcfolder"):
        """
        根据元数据记录，精准清理源文件夹中的明文原文件
        """
        print("开始清理原明文文件...")
        
        # self.metadata["files"].keys() 拿到的正是所有成功导入的文件名（如 ['photo.jpg', 'readme.txt']）
        for file_name in self.metadata["files"].keys():
            # 拼接出该明文文件的完整路径
            target_path = os.path.join(src_folder, file_name)
            
            try:
                if os.path.exists(target_path):
                    os.remove(target_path)  
                    print(f"已成功删除明文原文件: {target_path}")
            except Exception as e:
                # 捕获异常，防止其中一个文件删除失败导致整个程序崩溃
                print(f" 警告：删除文件 {target_path} 失败，原因: {e}")
        os.remove('json.db')        
        print("明文清理工作完成。")
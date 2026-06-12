import os
from sm4 import sm4_crypt_block,sm4_key_schedule
import math
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures import ThreadPoolExecutor, as_completed
#sm4_crypt_block(rk, block_bytes):(round_keys[::-1], ciphertext)
def pkcs7_padding(data):
    """对最后不足 16 字节的数据进行 PKCS7 填充"""
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)

def pkcs7_unpadding(data):
    """去除 PKCS7 填充"""
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding or wrong key!")
    return data[:-pad_len]

# def process_file(input_path, output_path, key, mode='encrypt'):
#     """
#     流式读取文件，分块加解密，并写回新文件
#     :param mode: 'encrypt' 或 'decrypt'
#     """
#     # 每次从硬盘读取 64KB (必须是 16 字节的整数倍，64KB = 4096 个 SM4 块)
#     BUFFER_SIZE = 64 * 1024 
#     BLOCK_SIZE = 16
#     if mode=='encrypt':
#         rk=sm4_key_schedule(key)
#     else:
#         rk=sm4_key_schedule(key)[::-1]
#     # 使用 'rb' 和 'wb' 确保以二进制流方式处理，防止回车换行符被操作系统篡改
#     with open(input_path, 'rb') as f_in, open(output_path, 'wb') as f_out:
#         while True:
#             buffer = f_in.read(BUFFER_SIZE)
            
#             if not buffer:
#                 # 已经读到文件末尾 (EOF)
#                 break
                
#             # 检查这是否是文件的最后一段数据（通过判断后续还有没有数据）
#             # peek(1) 可以预览接下来的 1 个字节而不移动文件指针
#             is_last_chunk = len(f_in.peek(1)) == 0

#             if mode == 'encrypt' and is_last_chunk:
#                 # 加密时：如果是最后一块数据，进行 PKCS7 填充
#                 buffer = pkcs7_padding(buffer)

#             # --- 核心：在内存缓冲区中进行 16 字节的分组处理 ---
#             processed_buffer = bytearray()
#             for i in range(0, len(buffer), BLOCK_SIZE):
#                 block = buffer[i:i+BLOCK_SIZE]
                
#                 # 如果是解密状态下的最后一块，需要特殊处理（先不写回，留着去填充）
#                 if mode == 'decrypt' and is_last_chunk and (i + BLOCK_SIZE >= len(buffer)):
#                     last_block_decrypted = sm4_crypt_block(rk, block)
#                     processed_buffer.extend(pkcs7_unpadding(last_block_decrypted))
#                 else:
#                     # 正常的中间块，直接加密/解密
#                     processed_block = sm4_crypt_block(rk, block)
#                     processed_buffer.extend(processed_block)

#             # 将处理完的整个缓冲区高速写入硬盘
#             f_out.write(processed_buffer)


# def batch_encrypt_folder(src_folder, dest_folder,key,mode='encrypt'):
#     i=0
#     """
#     遍历源文件夹，依次加密所有文件，并保存到目标文件夹
#     """
#     # 确保目标文件夹存在，如果不存在则自动创建
#     if mode=='encrypt':
#         if not os.path.exists(dest_folder):
#             os.makedirs(dest_folder)

#         # 1. 读取文件夹内所有文件及子文件夹的名称列表
#         files_list = os.listdir(src_folder)

#         print(f"开始批量加密，共发现 {len(files_list)} 个待处理项...")

#         for file_name in files_list:
#             # 2. 安全拼接得到原文件的完整绝对/相对路径
            
#             input_path = os.path.join(src_folder, file_name)
            
#             # 3. 健壮性检查：如果是子文件夹则跳过（本示例只处理单层文件）
#             if os.path.isdir(input_path):
#                 continue

#             # 4. 设计加密后的文件名（例如在原文件名后加上国密专用后缀 .sm4）
#             # 如果是解密 mode='decrypt'，这里可以改成去掉 .sm4 后缀
#             encrypted_file_name = file_name + ".sm4"
#             output_path = os.path.join(dest_folder, encrypted_file_name)

#             try:
#                 print(f"正在加密: {file_name} -> {encrypted_file_name}")
                
#                 # 5. 调用你之前写好的流式读写加解密引擎
#                 process_file(input_path, output_path, key[i], mode)
#                 i+=1
#                 # 6. 如果是“移入”文件库，在报告中提到此处需要进行安全擦除（Shredding）并删除原文件
#                 # os.remove(input_path) 
            
#             except Exception as e:
#                 print(f"文件 {file_name} 加密失败，错误原因: {e}")
#     if mode=='DEcrypt':
#         if not os.path.exists(src_folder):
#             os.makedirs(src_folder)

#         # 1. 读取文件夹内所有文件及子文件夹的名称列表
#         files_list = os.listdir(dest_folder)

#         print(f"开始批量解密，共发现 {len(files_list)} 个待处理项...")

#         for file_name in files_list:
#             # 2. 安全拼接得到原文件的完整绝对/相对路径
            
#             input_path = os.path.join(dest_folder, file_name)
            
#             # 3. 健壮性检查：如果是子文件夹则跳过（本示例只处理单层文件）
#             if os.path.isdir(input_path):
#                 continue

#             # 4. 设计加密后的文件名（例如在原文件名后加上国密专用后缀 .sm4）
#             # 如果是解密 mode='decrypt'，这里可以改成去掉 .sm4 后缀
#             encrypted_file_name = file_name - ".sm4"
#             output_path = os.path.join(src_folder, encrypted_file_name)

#             try:
#                 print(f"正在加密: {file_name} -> {encrypted_file_name}")
                
#                 # 5. 调用你之前写好的流式读写加解密引擎
#                 process_file(input_path, output_path, key[i], mode)
#                 i+=1
#                 # 6. 如果是“移入”文件库，在报告中提到此处需要进行安全擦除（Shredding）并删除原文件
#                 # os.remove(input_path) 
            
#             except Exception as e:
#                 print(f"文件 {file_name} 解密失败，错误原因: {e}")
#     print("批量加解密任务结束！")


##############################################################
# 抽离纯计算的 Worker 函数（必须在全局作用域，方便多进程 Pickle 序列化）
def _encrypt_chunk_worker(chunk_index, buffer, rk, is_last_chunk, mode='encrypt'):
    """
    高度优化的纯 Python 计算 Worker
    """
    if is_last_chunk and mode == 'encrypt':
        # 仅在最后一个块在末尾进行 PKCS7 填充
        pad_len = 16 - (len(buffer) % 16)
        buffer += bytes([pad_len] * pad_len)

    buffer_len = len(buffer)
    # ：预先分配 bytearray 内存空间，避免增量扩容（Memory Allocation Minimization）
    out_buffer = bytearray(buffer_len)
    
    #2将全局函数局部化
    crypt_block = sm4_crypt_block
    
   #优化点 3：利用 memoryview 建立无拷贝切片（Zero-Copy Slicing）
    # 传统 buffer[i:i+16] 会复制内存，memoryview 只是创建指针引用
    mem_view = memoryview(buffer)
    out_view = memoryview(out_buffer)

    # 执行底层高密度单指针循环
    for i in range(0, buffer_len, 16):
        # 无拷贝提取 16 字节并直接送入密码学置换
        out_view[i:i+16] = crypt_block(rk, mem_view[i:i+16])

    if is_last_chunk and mode == 'decrypt':
        # 如果是解密流的最后一块，在 Worker 内部安全剥离填充
        pad_len = out_buffer[-1]
        return chunk_index, bytes(out_buffer[:-pad_len])

    return chunk_index, bytes(out_buffer)
def _decrypt_chunk_worker(chunk_index, buffer, rk, is_last_chunk):

    buffer_len = len(buffer)
    out_buffer = bytearray(buffer_len) # 预分配内存，防御内存颠簸
    crypt_block = sm4_crypt_block       # 局部变量化全局函数
    
    mem_view = memoryview(buffer)       # 建立零拷贝视图，消灭 26万次切片拷贝
    out_view = memoryview(out_buffer)

    # 核心解密循环（rk 在外层已完成倒序 [::-1]，这里直接顺次执行即可）
    for i in range(0, buffer_len, 16):
        out_view[i:i+16] = crypt_block(rk, mem_view[i:i+16])

    # 如果是解密流的最后一个物理块，执行就地安全剥离填充（Unpadding）
    if is_last_chunk:
        pad_len = out_buffer[-1]
        # 稳健性防御检查，防止由于密钥错误解密出乱码导致越界崩溃
        if pad_len < 1 or pad_len > 16:
            raise ValueError("Invalid padding or wrong decryption key!")
        return chunk_index, bytes(out_buffer[:-pad_len])

    return chunk_index, bytes(out_buffer)


# 2：主流程函数
def process_file_parallel(input_path, output_path, key, mode='encrypt'):
    
    """
    流式并行读取文件，利用进程池分块加解密，写回新文件
    """
    BUFFER_SIZE = 4*1024*1024  
    
    if mode == 'encrypt':
        rk = sm4_key_schedule(key)
        worker_func = _encrypt_chunk_worker
    else:
        rk = sm4_key_schedule(key)[::-1]
        worker_func = _decrypt_chunk_worker

    # 1. 获取文件大小，计算总块数（为了准确抓到 is_last_chunk）
    file_size = os.path.getsize(input_path)
    if file_size == 0:
        # 空文件特殊处理
        with open(output_path, 'wb') as f_out:
            if mode == 'encrypt':
                f_out.write(pkcs7_padding(b''))
        return

    total_chunks = math.ceil(file_size / BUFFER_SIZE)

    # 2. 启动多进程并发调度
    futures = {}
    print(f'core:{16}')
    # 限制最大进程数为主机 CPU 核心数，避免创建过多进程导致上下文切换（Context Switch）开销
    with ProcessPoolExecutor(16) as executor: #"""os.cpu_count()"""
        with open(input_path, 'rb') as f_in:
            for chunk_index in range(total_chunks):
                buffer = f_in.read(BUFFER_SIZE)
                is_last_chunk = (chunk_index == total_chunks - 1)
                
                # 异步提交给多核 CPU 计算，主进程绝不阻塞在底层加密上
                future = executor.submit(worker_func, chunk_index, buffer, rk, is_last_chunk)
                futures[chunk_index] = future

        # 按严格的物理顺序写回结果，防止文件乱序损坏
        with open(output_path, 'wb') as f_out:
            for chunk_index in range(total_chunks):
                # 顺次取出每个块的执行结果，若子进程还没算完，此处会阻塞等待它完成
                _, processed_data = futures[chunk_index].result()
                f_out.write(processed_data)
#######################################################
# def _encrypt_chunk_worker(buffer, rk, is_last_chunk):
#     """
#     高度优化的纯 Python 线程加密 Worker
#     """
#     if is_last_chunk:
#         pad_len = 16 - (len(buffer) % 16)
#         buffer += bytes([pad_len] * pad_len)

#     buffer_len = len(buffer)
#     out_buffer = bytearray(buffer_len) # 共享内存下的预分配，速度极快
#     crypt_block = sm4_crypt_block
    
#     mem_view = memoryview(buffer)
#     out_view = memoryview(out_buffer)

#     for i in range(0, buffer_len, 16):
#         out_view[i:i+16] = crypt_block(rk, mem_view[i:i+16])

#     return bytes(out_buffer)


# def _decrypt_chunk_worker(buffer, rk, is_last_chunk):
#     """
#     高度优化的纯 Python 线程解密 Worker
#     """
#     buffer_len = len(buffer)
#     out_buffer = bytearray(buffer_len)
#     crypt_block = sm4_crypt_block
    
#     mem_view = memoryview(buffer)
#     out_view = memoryview(out_buffer)

#     for i in range(0, buffer_len, 16):
#         out_view[i:i+16] = crypt_block(rk, mem_view[i:i+16])

#     if is_last_chunk:
#         pad_len = out_buffer[-1]
#         if pad_len < 1 or pad_len > 16:
#             raise ValueError("Invalid padding or wrong decryption key!")
#         return bytes(out_buffer[:-pad_len])

#     return bytes(out_buffer)


# def process_file_parallel(input_path, output_path, key, mode='encrypt'):
#     """
#     Linux 优化版：高性能多线程流式滑动窗口引擎
#     """
#     BUFFER_SIZE = 4 * 1024 * 1024  # 4MB 黄金尺寸缓冲区
    
#     if mode == 'encrypt':
#         rk = sm4_key_schedule(key)
#         worker_func = _encrypt_chunk_worker
#     else:
#         rk = sm4_key_schedule(key)[::-1]
#         worker_func = _decrypt_chunk_worker

#     file_size = os.path.getsize(input_path)
#     if file_size == 0:
#         with open(output_path, 'wb') as f_out:
#             if mode == 'encrypt':
#                 f_out.write(bytes([16] * 16))
#         return

#     total_chunks = math.ceil(file_size / BUFFER_SIZE)
    
#     # 🚀 修改点 2：动态调配主机全量 CPU 核心线程数（干掉硬编码的2）
#     max_threads = os.cpu_count()
#     print(f"[Linux内核加速] 启动 ThreadPoolExecutor | 最大线程数: {max_threads} | 模式: {mode}")

#     # 🚀 修改点 3：改用 ThreadPoolExecutor 块
#     with ThreadPoolExecutor(max_workers=max_threads) as executor:
#         with open(input_path, 'rb') as f_in:
#             future_to_chunk = {}
#             for chunk_index in range(total_chunks):
#                 buffer = f_in.read(BUFFER_SIZE)
#                 is_last_chunk = (chunk_index == total_chunks - 1)
                
#                 # 线程池提交：由于线程间直接共享物理内存中的 buffer 变量指针
#                 # 这里瞬间完成提交，开销为 O(1)，绝不产生 pickle 序列化！
#                 future = executor.submit(worker_func, buffer, rk, is_last_chunk)
#                 future_to_chunk[future] = chunk_index

#         # 🚀 异步流式滑动窗口排序机制（Memory Sliding Window）
#         write_window = {}
#         next_chunk_to_write = 0
        
#         with open(output_path, 'wb') as f_out:
#             # as_completed 谁先算完，主线程立刻无阻塞收回并落盘
#             for future in as_completed(future_to_chunk):
#                 chunk_index = future_to_chunk[future]
#                 processed_data = future.result()
                
#                 # 乱序数据推入滑动窗口字典
#                 write_window[chunk_index] = processed_data
                
#                 # 检查网格是否可以向后滑动（顺序落盘）
#                 while next_chunk_to_write in write_window:
#                     f_out.write(write_window.pop(next_chunk_to_write))
#                     next_chunk_to_write += 1  # 推进物理写指针
###############################################################
# import os
# import math
# from concurrent.futures import ProcessPoolExecutor
# from multiprocessing import shared_memory
# from sm4 import sm4_crypt_block, sm4_key_schedule

# # ... pkcs7_padding 和 pkcs7_unpadding 保持不变 ...

# def _encrypt_chunk_worker_shm(chunk_index, shm_name, buffer_len, rk, is_last_chunk, mode='encrypt'):
#     """
#     Windows 优化的 Worker：通过共享内存名称直接绑定，消灭 Pickle 序列化
#     """
#     # 绑定已存在的共享内存
#     existing_shm = shared_memory.SharedMemory(name=shm_name)
    
#     try:
#         # 将共享内存块映射为 memoryview
#         mem_view = memoryview(existing_shm.buf)[:buffer_len]
        
        
#         # 只有在加密且是最后一块时，才可能需要处理 Padding 后的扩容
#         # 注意：共享内存大小通常预留充足
#         if is_last_chunk and mode == 'encrypt':
#             pad_len = 16 - (buffer_len % 16)
#             # 转换为 mutable bytearray 进行处理
#             buffer_data = bytearray(mem_view) + bytes([pad_len] * pad_len)
#             buffer_len = len(buffer_data)
#             mem_view = memoryview(buffer_data)
        
#         out_buffer = bytearray(buffer_len)
#         out_view = memoryview(out_buffer)
#         crypt_block = sm4_crypt_block

#         # 核心置换循环
#         for i in range(0, buffer_len, 16):
#             out_view[i:i+16] = crypt_block(rk, mem_view[i:i+16])

#         if is_last_chunk and mode == 'decrypt':
#             pad_len = out_buffer[-1]
#             if pad_len < 1 or pad_len > 16:
#                 raise ValueError("Invalid padding or wrong decryption key!")
#             return chunk_index, bytes(out_buffer[:-pad_len])
#         del mem_view
#         del out_view
#         return chunk_index, bytes(out_buffer)
        
#     finally:
#         existing_shm.close() # 及时断开映射，防止句柄泄漏


# def process_file_parallel(input_path, output_path, key, mode='encrypt'):
#     """
#     Windows 专属高性能多进程流式引擎（基于共享内存池）
#     """
#     BUFFER_SIZE = 4 * 1024 * 1024  # 4MB
    
#     if mode == 'encrypt':
#         rk = sm4_key_schedule(key)
#     else:
#         rk = sm4_key_schedule(key)[::-1]

#     file_size = os.path.getsize(input_path)
#     if file_size == 0:
#         with open(output_path, 'wb') as f_out:
#             if mode == 'encrypt':
#                 f_out.write(bytes([16] * 16))
#         return

#     total_chunks = math.ceil(file_size / BUFFER_SIZE)
#     max_workers = os.cpu_count()

#     # 预先分配一组共享内存块（数量等于并发核心数），实现复用
#     # 为应对加密 Padding 扩容，预留尺寸 + 16
#     shm_pool = [shared_memory.SharedMemory(create=True, size=BUFFER_SIZE + 16) for _ in range(max_workers)]
    
#     futures = {}
    
#     try:
#         with ProcessPoolExecutor(max_workers=max_workers) as executor:
#             with open(input_path, 'rb') as f_in:
#                 for chunk_index in range(total_chunks):
#                     # 轮询复用共享内存块
#                     shm = shm_pool[chunk_index % max_workers]
                    
#                     # 直接读入共享内存的 buffer 中，避免 Python 堆内存拷贝
#                     buffer_len = f_in.readinto(shm.buf)
#                     is_last_chunk = (chunk_index == total_chunks - 1)
                    
#                     # 关键优化：传递 shm.name (字符串) 而不是几兆的 bytes 数据
#                     # 使得跨进程 IPC 的通信开销从 O(N) 降到 O(1)
#                     future = executor.submit(
#                         _encrypt_chunk_worker_shm, 
#                         chunk_index, shm.name, buffer_len, rk, is_last_chunk, mode
#                     )
#                     futures[chunk_index] = future

#             # 顺序写回
#             with open(output_path, 'wb') as f_out:
#                 for chunk_index in range(total_chunks):
#                     _, processed_data = futures[chunk_index].result()
#                     f_out.write(processed_data)
                    
#     finally:
#         # 彻底释放和销毁共享内存，防止系统级内存泄漏（Memory Leak）
#         for shm in shm_pool:
#             try:
#                 shm.close()
#                 shm.unlink()
#             except Exception:
#                 pass
#include <linux/module.h>     // Core header for loading LKM into the kernel
#include <linux/kernel.h>     // Contains types, macros, and functions for the kernel
#include <linux/init.h>       // Macros used to mark functions as module entry/exit
#include <linux/fs.h>         // File operations structure
#include <linux/cdev.h>       // Character device structure
#include <linux/uaccess.h>    // Required for copy_to_user and copy_from_user
#include <linux/slab.h>       // Required for memory allocation functions (kmalloc)
#include "./procrastinator/heap.h"
// --- Device Configuration ---
#define DEVICE_NAME "procrastinator"
#define CLASS_NAME  "procrastinator"
#define BUFFER_SIZE 256
#define MAX_SIZE    BUFFER_SIZE

// Global variables for device
static dev_t dev_num;                   // Stores our combined major/minor number
static struct class* simple_class = NULL; // Pointer to the device class
static struct cdev simple_cdev;           // Character device structure



static int procrastinator_open(struct inode *inode, struct file *file)
{
    // The device is successfully opened
    pr_info("Procrastinator: Device opened.\n");
    return 0;
}

/**
 * @brief Called when a user application closes the device file
 */
static int procrastinator_release(struct inode *inode, struct file *file)
{
    pr_info("procrastinator: Device closed.\n");
    return 0;
}

#define ALLOC 0x1337
#define EDIT 0x1338
#define FREE 0x1339
#define GET 0x1400

typedef struct procrastinator_cmd {
  size_t index;
  size_t length;
  char* user_data;
} procrastinator_cmd;

typedef struct entry {
  size_t length;
  char* name;
} entry;


entry* entries[0x10] = {0};

static long procrastinator_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{   
  pr_info("Procrastinator: ioctl command received (cmd: 0x%x).\n", cmd);
  procrastinator_cmd cmd_kek;
  entry* entrex = NULL;
  int res = 0;
  res = copy_from_user(&cmd_kek,(__user void*)arg,sizeof(procrastinator_cmd)); //get command from user
  switch(cmd) {
    case ALLOC:
      if(cmd_kek.index >= 0x10 || cmd_kek.length >= 0x400) {
        pr_err("Oob detected.");
        return -1;
      }
      entries[cmd_kek.index] = procr_malloc(sizeof(entry));
      entries[cmd_kek.index]->length = cmd_kek.length;
      entries[cmd_kek.index]->name = procr_malloc(cmd_kek.length);
      pr_info("Allocated successfully");
    break;
    case EDIT:
      if(cmd_kek.index >= 0x10) {
        pr_err("Oob detected.");
        return -1;
      }
      entrex = entries[cmd_kek.index];
      if(!entrex) {
        pr_err("Entry does not exist.");
        return -1;
      }
      res = copy_from_user(entrex->name,cmd_kek.user_data,entrex->length);
      pr_info("Edited successfully");
    break;
    case GET:
      if(cmd_kek.index >= 0x10) {
        pr_err("Oob detected.");
        return -1;
      }
      entrex = entries[cmd_kek.index];
      if(!entrex) {
        pr_err("Entry does not exist.");
        return -1;
      }
      res = copy_to_user(cmd_kek.user_data,entrex->name,entrex->length);
      pr_info("Got data.");
    break;
    case FREE:
      if(cmd_kek.index >= 0x10) {
        pr_err("Oob detected.");
        return -1;
      }
      entrex = entries[cmd_kek.index];
      if(!entrex) {
        pr_err("Entry does not exist.");
        return -1;
      }
      procr_free(entrex->name);
      procr_free(entrex);
      pr_info("Freed successfully");
    break;
    default:
      pr_err("Procrastinator error: unknown command: %x",cmd);
    break;
  }
  return 0;
}

// --- Device Structure (file_operations) ---
static const struct file_operations fops = {
    .owner = THIS_MODULE,
    .open  = procrastinator_open,
    .release = procrastinator_release,
    .unlocked_ioctl = procrastinator_ioctl,
};

// --- Module Initialization ---
static int __init simple_driver_init(void)
{
    int ret;
    pr_info("TASK SIZE IS: %lx", TASK_SIZE);
    pr_info("Procrastinator: Initializing...\n");

    // 1. Allocate a major number dynamically
    ret = alloc_chrdev_region(&dev_num, 0, 1, DEVICE_NAME);
    if (ret < 0) {
        pr_err("Procrastinator: Failed to allocate major number.\n");
        return ret;
    }
    // 2. Create a device class (will show up in /sys/class)
    simple_class = class_create(CLASS_NAME);
    if (IS_ERR(simple_class)) {
        pr_err("Procrastinator: Failed to create device class.\n");
        unregister_chrdev_region(dev_num, 1);
        return PTR_ERR(simple_class);
    }
    pr_info("Procrastinator: Device class created successfully.\n");

    // 3. Create the device file (/dev/simple_driver)
    if (IS_ERR(device_create(simple_class, NULL, dev_num, NULL, DEVICE_NAME))) {
        pr_err("Procrastinator: Failed to create device.\n");
        class_destroy(simple_class);
        unregister_chrdev_region(dev_num, 1);
        return -1;
    }
    pr_info("Procrastinator: Device file /dev/%s created.\n", DEVICE_NAME);

    // 4. Initialize the cdev structure and add it to the kernel
    cdev_init(&simple_cdev, &fops);
    simple_cdev.owner = THIS_MODULE;
    ret = cdev_add(&simple_cdev, dev_num, 1);
    if (ret < 0) {
        pr_err("Procrastinator: Failed to add cdev.\n");
        device_destroy(simple_class, dev_num);
        class_destroy(simple_class);
        unregister_chrdev_region(dev_num, 1);
        return ret;
    }
    return 0;
}

// --- Module Exit ---
static void __exit simple_driver_exit(void)
{
    cdev_del(&simple_cdev);
    device_destroy(simple_class, dev_num);
    class_destroy(simple_class);
    unregister_chrdev_region(dev_num, 1);
    pr_info("procrastinator =(\n");
}

// Tell the kernel what functions to call at init and exit time
module_init(simple_driver_init);
module_exit(simple_driver_exit);

// --- Module Metadata ---
MODULE_LICENSE("GPL");
MODULE_AUTHOR("phoen1xxx");
MODULE_DESCRIPTION("A simple memory accessing accellerating driver");
MODULE_VERSION("1.0");

